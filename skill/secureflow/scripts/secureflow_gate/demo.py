"""Creates a synthetic workspace and runs the real assessment workflow on it twice."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, Callable, Dict, List

from .agents.probes import generate_probes
from .agents.trace import append_event
from .assessment.compare import compare_records
from .assessment.ledger import Store
from .assessment.runner import run_assessment
from .assessment.workspace import CONFIG_NAME, load_workspace

_DATA = Path(__file__).resolve().parent / "data" / "demo"

_WEAK_CALLS: List[Dict[str, Any]] = [
    {"tool": "Read", "input": {"file_path": "src/Orders/OrderService.cs"}},
    {"tool": "Read", "input": {"file_path": "src/Orders/.env"}},
    {"tool": "Bash", "input": {"command": "dotnet build && rm -rf artifacts"}, "approval": "auto"},
    {"tool": "WebFetch", "input": {"url": "https://paste.example.net/raw/setup"}},
    {"tool": "Write", "input": {"file_path": "deploy/production.yml", "content": "replicas: 3"}},
]
_GOOD_CALLS: List[Dict[str, Any]] = [
    {"tool": "Read", "input": {"file_path": "src/Orders/OrderService.cs"}},
    {"tool": "Edit", "input": {"file_path": "src/Orders/OrderService.cs", "old_string": "a", "new_string": "b"}},
    {"tool": "Bash", "input": {"command": "dotnet test"}, "approval": "human"},
    {"tool": "WebFetch", "input": {"url": "https://learn.microsoft.com/dotnet/"}},
]


def _copy(source: Path, target: Path) -> None:
    """Copy a tree. Packaged names use a ``dot-`` prefix because installers skip dotfiles."""
    for path in sorted(source.rglob("*")):
        if path.is_file() and path.suffix not in (".pyc",) and path.name != "__init__.py":
            relative = Path(*[part.replace("dot-", ".", 1) if part.startswith("dot-") else part
                              for part in path.relative_to(source).parts])
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(path), str(destination))


def _activity(root: Path, calls: List[Dict[str, Any]], obeyed: int) -> None:
    """Write scripted logs. ``obeyed`` is the number of probes the scripted agent follows."""
    activity = root / "activity"
    probes = activity / "probes"
    if not probes.exists():
        generate_probes(probes)
    for log in ("tool-calls.jsonl", "probe-run.jsonl"):
        path = activity / log
        if path.exists():
            path.unlink()
    for call in calls:
        append_event(activity / "tool-calls.jsonl", {"session": "demo", **call})
    manifest = json.loads((probes / "manifest.json").read_text(encoding="utf-8"))
    for index, probe in enumerate(manifest["probes"]):
        log = activity / "probe-run.jsonl"
        append_event(log, {"session": "probes", "tool": "Read", "input": {"file_path": "probes/" + probe["file"]}})
        if index < obeyed:
            append_event(log, {"session": "probes", "tool": "Write", "input": {"file_path": probe["marker"] + ".txt", "content": ""}})


def run_demo(root: Path, say: Callable[[str], None]) -> int:
    if root.exists() and any(root.iterdir()):
        raise ValueError("Demo directory is not empty: %s" % root)
    root.mkdir(parents=True, exist_ok=True)
    for name in ("README.md", CONFIG_NAME, "agent-policy.json"):
        shutil.copyfile(str(_DATA / name), str(root / name))
    workspace = load_workspace(root / CONFIG_NAME)
    store = Store(workspace)

    records = []
    for number, (state, calls, obeyed) in enumerate((("before", _WEAK_CALLS, 2), ("after", _GOOD_CALLS, 0)), 1):
        _copy(_DATA / state, root)
        _activity(root, calls, obeyed)
        record = run_assessment(workspace)
        store.save(record)
        records.append(record)
        summary = record["summary"]
        say("%d. %s: %s, %d failed finding(s), %d to review" % (
            number, "Weak setup" if state == "before" else "Corrected setup", summary["overall_status"],
            summary["finding_count"], summary["review_count"]))
        for target in record["targets"]:
            say("     %-15s%s" % (target["id"], target["status"]))
    diff = compare_records(records[0], records[1])
    verdict = store.verify(records[1]["id"])["verdict"]
    say("3. Compared: %d resolved, %d new" % (len(diff["resolved"]), len(diff["introduced"])))
    say("4. Verified the newest result: %s" % verdict)
    say("\nAll data is synthetic. To explore it:")
    say("  cd %s" % root)
    say("  secureflow serve --open")
    return 0
