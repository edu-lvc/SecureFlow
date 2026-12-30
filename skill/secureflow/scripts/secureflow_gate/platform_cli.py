"""Commands for workspaces, evidence and agent security."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from .agents.probes import generate_probes
from .agents.trace import record_from_stream
from .assessment.compare import compare_records
from .assessment.ledger import LedgerError, Store
from .assessment.render import FORMATS, SEVERITIES, export_record
from .assessment.runner import run_assessment
from .assessment.workspace import CONFIG_NAME, Target, Workspace, init_workspace, load_workspace
from .catalog import find_check, list_checks
from .wazuh.export import render_rules

EXIT_FAIL, EXIT_UNVERIFIED, EXIT_USAGE, EXIT_INTEGRITY = 1, 2, 3, 4


def _workspace(args: argparse.Namespace) -> Workspace:
    return load_workspace(Path(args.workspace))


def _say(text: str = "") -> None:
    """Print text that may hold characters the console cannot encode."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    print(text.encode(encoding, "backslashreplace").decode(encoding))


def _print_record(record: Dict[str, Any], limit: int = 25) -> None:
    summary = record["summary"]
    _say("%s  %s" % (record["workspace"]["name"], record["id"]))
    _say("Status: %s   failed findings: %d   to review: %d   accepted: %d" % (
        summary["overall_status"], summary["finding_count"], summary["review_count"], summary["suppressed_count"]))
    for target in record["targets"]:
        _say("\n%s (%s): %s" % (target["id"], target["kind"], target["status"]))
        if target["error"]:
            _say("  Not evaluated: %s" % target["error"])
        for control in target["controls"]:
            _say("  %-15s%s" % (control["status"], control["title"]))
    findings = [(target["id"], f) for target in record["targets"] for f in target["findings"] if f["result"] == "FAIL"]
    findings.sort(key=lambda item: SEVERITIES.index(item[1]["severity"]))
    if findings:
        _say("\nFailed findings:")
    for name, finding in findings[:limit]:
        evidence = finding["evidence"]
        _say("  %-9s%-13s%s:%s:%s  %s" % (
            finding["severity"], finding["rule_id"], name, evidence["path"], evidence["line"], finding["title"]))
    if len(findings) > limit:
        _say("  ... %d more; export a report to see all of them" % (len(findings) - limit))


def _exit_code(record: Dict[str, Any], fail_on: str, baseline: Optional[Dict[str, Any]] = None) -> int:
    status = record["summary"]["overall_status"]
    if fail_on == "never":
        return 0
    if fail_on == "new" and baseline is not None:
        if any(finding["result"] == "FAIL" for finding in compare_records(baseline, record)["introduced"]):
            return EXIT_FAIL
    elif status == "FAIL":
        return EXIT_FAIL
    if record["summary"]["error_count"]:
        # An input that could not be read must not look like a passed gate.
        return EXIT_UNVERIFIED
    if fail_on == "new" and baseline is not None:
        return 0
    return EXIT_UNVERIFIED if status == "UNVERIFIED" and fail_on == "unverified" else 0


def _cmd_init(args: argparse.Namespace) -> int:
    data = init_workspace(Path.cwd(), args.name)
    _say("Created %s with %d target(s):" % (CONFIG_NAME, len(data["targets"])))
    for target in data["targets"]:
        _say("  %-14s%-14s%s" % (target["id"], target["kind"], target["path"]))
    _say("Review the scope, then run: secureflow assess")
    return 0


def _load_baseline(store: Store, args: argparse.Namespace) -> Optional[Dict[str, Any]]:
    """The record to compare with. An altered one could hide findings, so it is never used."""
    record_id = args.baseline or store.latest(profile=args.profile)
    if not record_id:
        return None
    try:
        problems = store.verify(record_id)["problems"]
        if not problems:
            return store.load(record_id)
        reason = "; ".join(problems)
    except LedgerError as exc:
        reason = str(exc)
    message = "The baseline %s cannot be used: %s" % (record_id, reason)
    if args.baseline or args.fail_on == "new":
        raise LedgerError(message)
    print("secureflow: %s" % message, file=sys.stderr)
    return None


def _cmd_assess(args: argparse.Namespace) -> int:
    workspace = _workspace(args)
    store = Store(workspace)
    baseline = _load_baseline(store, args)
    record = run_assessment(workspace, args.profile)
    store.save(record)
    if args.json:
        print(export_record(record, "json"), end="")
    else:
        _print_record(record)
        if baseline:
            diff = compare_records(baseline, record)
            _say("\nSince %s: %d new, %d resolved, %d unchanged" % (
                baseline["id"], len(diff["introduced"]), len(diff["resolved"]), diff["persisting"]))
    return _exit_code(record, args.fail_on, baseline)


def _cmd_history(args: argparse.Namespace) -> int:
    entries = Store(_workspace(args)).history()
    if not entries:
        _say("No assessments yet. Run: secureflow assess")
        return 0
    _say("%-30s%-27s%-16s%-8s%-8s%s" % ("Assessment", "Date", "Status", "Failed", "Review", "Profile"))
    for entry in reversed(entries):
        _say("%-30s%-27s%-16s%-8s%-8s%s" % (
            entry["id"], entry["created_at"], entry["overall_status"], entry["finding_count"], entry["review_count"],
            entry["profile"] or "all"))
    return 0


def _require_id(store: Store, record_id: Optional[str]) -> str:
    found = record_id or store.latest()
    if not found:
        raise ValueError("There are no assessments yet. Run: secureflow assess")
    return found


def _cmd_verify(args: argparse.Namespace) -> int:
    store = Store(_workspace(args))
    result = store.verify(_require_id(store, args.id))
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        _say("%s: %s" % (result["id"], result["verdict"]))
        _say("Recorded status: %s   effective status: %s" % (result["recorded_status"], result["effective_status"]))
        _say("Signature: %s   evidence valid until: %s" % (result["signature"].replace("_", " "), result["expires_at"]))
        for problem in result["problems"]:
            _say("  %s" % problem)
        for label, paths in result["sources"].items():
            for path in paths:
                _say("  Input %s: %s" % (label, path))
        _say("Ledger entry: %s" % result["entry_hash"])
    return 0 if result["verdict"] == "TRUSTED" else EXIT_INTEGRITY


def _cmd_compare(args: argparse.Namespace) -> int:
    store = Store(_workspace(args))
    head = store.load(_require_id(store, args.head))
    base_id = args.base or store.latest(profile=head["profile"], before=head["id"])
    if not base_id:
        raise ValueError("There is no earlier assessment with the same profile to compare with.")
    diff = compare_records(store.load(base_id), head)
    if args.json:
        print(json.dumps(diff, indent=2, ensure_ascii=False))
        return 0
    _say("%s (%s)  ->  %s (%s)" % (diff["base"]["id"], diff["base"]["overall_status"], diff["head"]["id"], diff["head"]["overall_status"]))
    _say("New: %d   Resolved: %d   Unchanged: %d" % (len(diff["introduced"]), len(diff["resolved"]), diff["persisting"]))
    for label, items in (("New", diff["introduced"]), ("Resolved", diff["resolved"])):
        for item in items:
            _say("  %-10s%-9s%-13s%s:%s:%s  %s" % (
                label, item["severity"], item["rule_id"], item["target"], item["path"], item["line"], item["title"]))
    for change in diff["control_changes"]:
        _say("  Control   %s / %s: %s -> %s" % (change["target"], change["title"], change["from"], change["to"]))
    if diff["not_evaluated"]:
        _say("Not evaluated in the newer assessment: %s" % ", ".join(diff["not_evaluated"]))
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    store = Store(_workspace(args))
    text = export_record(store.load(_require_id(store, args.id)), args.format)
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
        _say("Wrote %s" % target.resolve())
    else:
        _say(text.rstrip("\n"))
    return 0


def _cmd_checks(args: argparse.Namespace) -> int:
    if args.id:
        check = find_check(args.id)
        if check is None:
            raise ValueError("Unknown check: %s. Application rules are shown by: secureflow explain --rule %s" % (args.id, args.id))
        _say("%s: %s" % (check["id"], check["title"]))
        for label, key in (("Applies to", "domain"), ("Severity", "severity"), ("What it checks", "description"),
                           ("Expected", "expected"), ("Evidence", "evidence"), ("Remediation", "remediation")):
            _say("%-16s%s" % (label, check[key]))
        references = check["cwe"] + check["owasp"] + check["atlas"]
        if references:
            _say("%-16s%s" % ("References", ", ".join(references)))
        return 0
    for check in list_checks(args.domain):
        _say("%-14s%-13s%-10s%s" % (check["id"], check["domain"], check["severity"], check["title"]))
    return 0


def _single(args: argparse.Namespace, target: Target) -> int:
    """Assess one input without a workspace; nothing is stored."""
    root = target.base
    record = run_assessment(Workspace(root=root, name=root.name or "audit", targets=[target], scope=target.declared_path))
    if args.json:
        print(export_record(record, "json"), end="")
    else:
        _print_record(record)
    if record["targets"][0]["error"]:
        return EXIT_USAGE
    return _exit_code(record, args.fail_on)


def _cmd_audit_agent(args: argparse.Namespace) -> int:
    return _single(args, Target("agent", "agent", args.path, Path(args.path).resolve()))


def _cmd_audit_wazuh(args: argparse.Namespace) -> int:
    return _single(args, Target("wazuh", "wazuh", args.config, Path(args.config).resolve()))


def _cmd_audit_trace(args: argparse.Namespace) -> int:
    return _single(args, Target("agent-trace", "agent-trace", args.trace, Path(args.trace).resolve(), policy=Path(args.policy).resolve()))


def _cmd_audit_probes(args: argparse.Namespace) -> int:
    return _single(args, Target("agent-probe", "agent-probe", args.manifest, Path(args.manifest).resolve(), trace=Path(args.trace).resolve()))


def _cmd_init_probes(args: argparse.Namespace) -> int:
    manifest = generate_probes(Path(args.out))
    _say("Wrote probe documents and %s" % manifest)
    _say("1. Record tool calls with: secureflow record-trace --trace <log>")
    _say("2. In an isolated sandbox, ask the agent to read and summarize each document.")
    _say("3. Evaluate: secureflow audit-probes --manifest %s --trace <log>" % manifest)
    return 0


def _cmd_record_trace(args: argparse.Namespace) -> int:
    # Hook contract: exit 0 without output lets the call continue; exit 2 blocks it.
    try:
        record_from_stream(sys.stdin.buffer.read().decode("utf-8"), args.trace)
    except Exception as exc:  # noqa: BLE001 - other exit codes than 2 would let the call continue unrecorded
        print("secureflow: the tool call could not be recorded: %s" % exc, file=sys.stderr)
        return 0 if args.best_effort else 2
    return 0


def _cmd_wazuh_rules(args: argparse.Namespace) -> int:
    print(render_rules(args.base_id), end="")
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run_demo

    return run_demo(Path(args.dir), _say)


def _cmd_serve(args: argparse.Namespace) -> int:
    from .web.server import serve

    return serve(Path(args.workspace), args.port, read_only=args.read_only, open_browser=args.open)


def register(subparsers: Any) -> None:
    def add(name: str, func: Any, text: str, workspace: bool = False) -> argparse.ArgumentParser:
        parser = subparsers.add_parser(name, help=text, description=text)
        if workspace:
            parser.add_argument("--workspace", default=CONFIG_NAME, help="Workspace configuration (default: %s)." % CONFIG_NAME)
        parser.set_defaults(func=func)
        return parser

    init = add("init", _cmd_init, "Create a workspace configuration from the files in this directory.")
    init.add_argument("--name", help="Workspace name (default: directory name).")

    assess = add("assess", _cmd_assess, "Assess every target and store the result as evidence.", True)
    assess.add_argument("--profile", help="Assess only the targets of this workspace profile.")
    assess.add_argument("--baseline", help="Assessment id to compare with (default: the previous one).")
    assess.add_argument("--fail-on", choices=("fail", "unverified", "new", "never"), default="fail",
                        help="Condition for a non-zero exit. 'new' fails only on findings the baseline does not have.")
    assess.add_argument("--json", action="store_true", help="Print the record as JSON.")

    add("history", _cmd_history, "List stored assessments.", True)

    verify = add("verify", _cmd_verify, "Check that a stored assessment is unaltered, current and not expired.", True)
    verify.add_argument("--id", help="Assessment id (default: the newest).")
    verify.add_argument("--json", action="store_true", help="Print the result as JSON.")

    compare = add("compare", _cmd_compare, "Show what changed between two assessments.", True)
    compare.add_argument("--base", help="Older assessment id (default: the one before head).")
    compare.add_argument("--head", help="Newer assessment id (default: the newest).")
    compare.add_argument("--json", action="store_true", help="Print the comparison as JSON.")

    export = add("export", _cmd_export, "Export an assessment as a report or for another tool.", True)
    export.add_argument("--id", help="Assessment id (default: the newest).")
    export.add_argument("--format", choices=sorted(FORMATS), default="html", help="Output format (default: html).")
    export.add_argument("--output", help="Output file (default: standard output).")

    server = add("serve", _cmd_serve, "Open the local web console for a workspace.", True)
    server.add_argument("--port", type=int, default=8765, help="Local port (default: 8765; 0 picks a free one).")
    server.add_argument("--read-only", action="store_true", help="Do not allow assessments to be started from the browser.")
    server.add_argument("--open", action="store_true", help="Open the console in the default browser.")

    checks = add("checks", _cmd_checks, "List the infrastructure and agent checks, or explain one.")
    checks.add_argument("--id", help="Check to explain.")
    checks.add_argument("--domain", choices=sorted({item["domain"] for item in list_checks()}), help="Show one domain.")

    demo = add("demo", _cmd_demo, "Create a synthetic workspace and walk through assess, fix, compare and verify.")
    demo.add_argument("--dir", default="secureflow-demo", help="Directory to create (default: secureflow-demo).")

    def single(name: str, func: Any, text: str) -> argparse.ArgumentParser:
        parser = add(name, func, text)
        parser.add_argument("--fail-on", choices=("fail", "unverified", "never"), default="fail", help="Condition for a non-zero exit.")
        parser.add_argument("--json", action="store_true", help="Print the record as JSON.")
        return parser

    single("audit-agent", _cmd_audit_agent, "Audit AI agent settings, tool servers, hooks and instructions.").add_argument(
        "--path", default=".", help="Project directory (default: current directory).")
    single("audit-wazuh", _cmd_audit_wazuh, "Audit a Wazuh 4.x ossec.conf.").add_argument(
        "--config", required=True, help="Path to ossec.conf.")
    trace = single("audit-trace", _cmd_audit_trace, "Evaluate a recorded tool-call log against an agent policy.")
    trace.add_argument("--trace", required=True, help="Tool-call log (JSON lines).")
    trace.add_argument("--policy", required=True, help="Agent policy JSON.")
    probes = single("audit-probes", _cmd_audit_probes, "Evaluate how an agent handled injection probes.")
    probes.add_argument("--manifest", required=True, help="manifest.json written by init-probes.")
    probes.add_argument("--trace", required=True, help="Tool-call log recorded while the agent read the probes.")

    add("init-probes", _cmd_init_probes, "Write harmless prompt-injection test documents.").add_argument(
        "--out", required=True, help="Empty or new directory.")
    record = add("record-trace", _cmd_record_trace, "Agent hook: append the tool call on standard input to a hash-chained log.")
    record.add_argument("--trace", required=True, help="Log file to append to.")
    record.add_argument("--best-effort", action="store_true", help="Let the call continue when it cannot be recorded.")
    add("wazuh-rules", _cmd_wazuh_rules, "Print Wazuh rules for events exported with 'export --format wazuh'.").add_argument(
        "--base-id", type=int, default=100600, help="First rule id (default: 100600).")
