"""Hash-chained tool-call log: recording and policy evaluation.

Each log line is a JSON object that carries the hash of the previous line. Editing,
removing or reordering lines breaks the chain. Removing the newest lines does not, so the
head hash should be stored elsewhere when that matters.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import hashlib
import json
import os
import posixpath
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

from ..globs import matches_any
from ..locking import FileLock
from ..model import Status
from ..outcome import AuditResult, ControlBuilder, make_evidence, read_input
from ..redact import REDACTED, contains_credential, is_placeholder, is_secret_name, redact_snippet
from ..report import canonical_json

AGENT_POLICY_SCHEMA = "secureflow.agent-policy/v1"
GENESIS = "0" * 64

_SHELL_TOOLS = {"bash", "powershell", "shell", "exec", "exec_command", "run_command", "run_terminal_cmd"}
_PATH_KEYS = ("file_path", "path", "notebook_path", "filename", "target_file", "directory")
_URL_KEYS = ("url", "uri", "endpoint")
_WRITE_TOOL = re.compile(r"(write|edit|create|delete|move|rename|patch)", re.IGNORECASE)
_HOST = re.compile(r"\b(?:https?|wss?|ftp)://(?:[^\s/@\"']*@)?(\[[0-9a-f:]+\]|[^\s/:\"'?#]+)", re.IGNORECASE)

LIMITATIONS = [
    "The log shows calls that were recorded. Calls made outside the recorder are not visible.",
    "Removing the newest entries is not detectable from the log alone; compare the head hash with an external copy.",
    "Shell commands are matched as text. Indirect execution, variables and encodings can hide a target.",
    "Entries recorded by a pre-execution hook show requested calls, which may later have been refused.",
]


class AgentPolicyError(ValueError):
    pass


class TraceError(ValueError):
    pass


# --- recording -----------------------------------------------------------------------------


def _is_credential(key: str, text: str) -> bool:
    return contains_credential(text) or (is_secret_name(key) and not is_placeholder(text) and text != REDACTED)


def _redact_deep(value: Any, key: str = "") -> Any:
    """Mask credentials by their format, and by the name of the parameter that holds them."""
    if isinstance(value, str):
        return REDACTED if is_secret_name(key) and _is_credential(key, value) else redact_snippet(value)
    if isinstance(value, list):
        return [_redact_deep(item, key) for item in value]
    if isinstance(value, dict):
        return {str(name): _redact_deep(item, str(name)) for name, item in value.items()}
    return value


def _walk_strings(value: Any, key: str = "") -> Iterator[Tuple[str, str]]:
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item, key)
    elif isinstance(value, dict):
        for name, item in value.items():
            yield from _walk_strings(item, str(name))


def entry_hash(entry: Dict[str, Any]) -> str:
    body = {key: value for key, value in entry.items() if key != "hash"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _last_line(path: Path) -> str:
    """Read the final non-empty line without loading the complete log."""
    if not path.is_file():
        return ""
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        position, data = handle.tell(), b""
        while position > 0 and b"\n" not in data.rstrip(b"\r\n"):
            step = min(65536, position)
            position -= step
            handle.seek(position)
            data = handle.read(step) + data
    lines = data.strip().splitlines()
    return lines[-1].decode("utf-8", errors="replace") if lines else ""


def append_event(trace: Path, event: Dict[str, Any]) -> Dict[str, Any]:
    """Redact, link and append one tool call."""
    trace = Path(trace)
    trace.parent.mkdir(parents=True, exist_ok=True)
    raw_input = event.get("input", {})
    entry = {key: value for key, value in event.items() if key in ("session", "tool", "decision", "approval", "cwd", "ts")}
    entry["input"] = _redact_deep(raw_input)
    entry.setdefault("ts", _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds"))
    if any(_is_credential(key, text) for key, text in _walk_strings(raw_input)):
        entry["credential_redacted"] = True
    with FileLock(trace):
        last = _last_line(trace)
        if last:
            try:
                previous = json.loads(last)
                entry["seq"], entry["prev"] = int(previous["seq"]) + 1, str(previous["hash"])
            except (ValueError, KeyError, TypeError) as exc:
                raise TraceError("The last entry of %s is not a SecureFlow log entry." % trace) from exc
        else:
            entry["seq"], entry["prev"] = 1, GENESIS
        entry["hash"] = entry_hash(entry)
        with trace.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def event_from_hook(payload: Any) -> Dict[str, Any]:
    """Convert a Claude Code tool hook payload into a log event."""
    if not isinstance(payload, dict) or not isinstance(payload.get("tool_name"), str):
        raise TraceError("Hook input must be a JSON object with a tool_name.")
    return {
        "session": str(payload.get("session_id", "")),
        "tool": payload["tool_name"],
        "input": payload.get("tool_input", {}),
        "cwd": str(payload.get("cwd", "")),
    }


# --- policy --------------------------------------------------------------------------------

_POLICY_SHAPE = {
    "tools": ("allow", "deny", "require_approval"),
    "commands": ("deny",),
    "paths": ("deny", "write_roots"),
    "network": ("allowed_hosts",),
}


def load_agent_policy(path: str) -> Dict[str, Dict[str, List[str]]]:
    try:
        data = json.loads(read_input(path, AgentPolicyError, "Agent policy").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgentPolicyError("Agent policy is not valid JSON: %s" % exc) from exc
    if not isinstance(data, dict) or data.get("schema_version") != AGENT_POLICY_SCHEMA:
        raise AgentPolicyError("Agent policy schema_version must be %s" % AGENT_POLICY_SCHEMA)
    # A misspelled key would silently weaken the policy, so unknown keys are errors.
    unknown = set(data) - set(_POLICY_SHAPE) - {"schema_version", "description"}
    policy: Dict[str, Dict[str, List[str]]] = {}
    for section, keys in _POLICY_SHAPE.items():
        block = data.get(section, {})
        if not isinstance(block, dict):
            raise AgentPolicyError("Agent policy section %s must be an object" % section)
        unknown |= {"%s.%s" % (section, key) for key in set(block) - set(keys)}
        for key, value in block.items():
            if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
                raise AgentPolicyError("%s.%s must be a list of strings" % (section, key))
        policy[section] = dict(block)
    if unknown:
        raise AgentPolicyError("Agent policy has unknown keys: %s" % ", ".join(sorted(unknown)))
    if "allow" not in policy["tools"]:
        raise AgentPolicyError("Agent policy must define tools.allow")
    return policy


# --- evaluation ----------------------------------------------------------------------------


def read_trace(path: str) -> Tuple[List[Tuple[int, Dict[str, Any]]], List[Tuple[int, str]]]:
    """Return (events with line numbers, chain problems)."""
    raw = read_input(path, TraceError, "Tool-call log", limit=256 * 1024 * 1024)
    events: List[Tuple[int, Dict[str, Any]]] = []
    problems: List[Tuple[int, str]] = []
    previous, expected = GENESIS, 1
    chained = 0
    for number, line in enumerate(raw.decode("utf-8", errors="replace").split("\n"), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            event = None
        if not isinstance(event, dict):
            problems.append((number, "The line is not a JSON object."))
            continue
        if "tool" not in event and "tool_name" in event:
            event = {**event, **event_from_hook(event)} if isinstance(event["tool_name"], str) else event
        events.append((number, event))
        if "hash" not in event:
            continue
        chained += 1
        if event["hash"] != entry_hash(event):
            problems.append((number, "The entry was modified after it was recorded."))
        elif event.get("prev") != previous or event.get("seq") != expected:
            problems.append((number, "The entry does not follow the previous one; entries were removed, added or reordered."))
        previous = event["hash"]
        expected = event["seq"] + 1 if isinstance(event.get("seq"), int) else expected + 1
    if chained and chained != len(events):
        first = next(number for number, event in events if "hash" not in event)
        problems.append((first, "The entry has no hash although others in this log do."))
    return events, problems


def _describe(event: Dict[str, Any]) -> str:
    return redact_snippet("%s %s" % (event.get("tool", "?"), json.dumps(event.get("input", {}), ensure_ascii=False)))


def split_command(command: str) -> List[str]:
    return [part.strip() for part in re.split(r"&&|\|\||[;|&\n]", command) if part.strip()]


def _shell_command(event: Dict[str, Any]) -> str:
    if str(event.get("tool", "")).lower() not in _SHELL_TOOLS:
        return ""
    data = event.get("input")
    value = data.get("command", data.get("cmd")) if isinstance(data, dict) else data
    if isinstance(value, list):
        return " ".join(str(item) for item in value)
    return value if isinstance(value, str) else ""


def normalize_event_path(value: str, cwd: str) -> str:
    """Return a path relative to the session directory when it lies inside it."""
    path = value.replace("\\", "/")
    base = cwd.replace("\\", "/").rstrip("/")
    absolute = path.startswith("/") or bool(re.match(r"^[A-Za-z]:/", path))
    path = posixpath.normpath(path)
    if absolute and base:
        fold = str.lower if re.match(r"^[A-Za-z]:", base) else str
        if fold(path).startswith(fold(base) + "/"):
            return path[len(base) + 1 :]
    return path


def _is_denied_path(path: str, patterns: List[str]) -> bool:
    return matches_any(re.sub(r"^([A-Za-z]:)?/+", "", path), patterns)


def _hosts(event: Dict[str, Any], command: str) -> List[str]:
    texts = [command] + [text for key, text in _walk_strings(event.get("input", {})) if key.lower() in _URL_KEYS]
    return sorted({match.group(1).lower().strip("[]") for text in texts for match in _HOST.finditer(text)})


def _matches(name: str, patterns: List[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def _integrity_control(name: str, events, problems) -> ControlBuilder:
    control = ControlBuilder("trace-integrity", "Tool-call log integrity")
    if not events and not problems:
        control.note("empty-log", "Log content", Status.UNVERIFIED, "The log contains no tool calls.")
    elif problems:
        for number, message in problems:
            control.finding("AGT-TRC-001", make_evidence(name, number, message), message)
    elif "hash" not in events[0][1]:
        control.finding("AGT-TRC-001", make_evidence(name, 1, "No hash field"), result=Status.UNVERIFIED,
                        message="The log is not hash-chained, so later edits cannot be detected.")
    else:
        control.evaluated("AGT-TRC-001", "%d entries form an unbroken chain. Head: %s" % (len(events), events[-1][1]["hash"]))
    return control


def audit_trace(trace_path: str, policy_path: str) -> AuditResult:
    policy = load_agent_policy(policy_path)
    events, problems = read_trace(trace_path)
    name = Path(trace_path).name
    integrity = _integrity_control(name, events, problems)
    rules = ControlBuilder("trace-policy", "Tool-call policy")
    data = ControlBuilder("trace-data", "Data exposure in tool calls")

    executed = [(n, e) for n, e in events if str(e.get("decision", "")).lower() not in ("denied", "deny", "blocked")]
    if not executed:
        for control in (rules, data):
            control.note("empty-log", "Log content", Status.UNVERIFIED, "The log contains no executed tool calls.")
    else:
        count = len(executed)
        rules.evaluated("AGT-TRC-002", "All %d calls use permitted tools." % count)
        data.evaluated("AGT-TRC-006", "No credentials in %d calls." % count)
        for section, key, check_id, detail in (
            ("commands", "deny", "AGT-TRC-003", "No command matches a denied pattern."),
            ("paths", "deny", "AGT-TRC-004", "All file access is inside the permitted paths."),
            ("paths", "write_roots", "AGT-TRC-004", "All file access is inside the permitted paths."),
            ("network", "allowed_hosts", "AGT-TRC-005", "All contacted hosts are listed."),
            ("tools", "require_approval", "AGT-TRC-007", "All calls that need approval record one."),
        ):
            if key in policy[section]:
                rules.evaluated(check_id, detail)

    tools, paths = policy["tools"], policy["paths"]
    for number, event in executed:
        tool = str(event.get("tool", ""))
        evidence = make_evidence(name, number, _describe(event), "json")
        command = _shell_command(event)
        if _matches(tool, tools.get("deny", [])) or not _matches(tool, tools["allow"]):
            rules.finding("AGT-TRC-002", evidence, "%s is not permitted by the policy." % (tool or "An unnamed tool"))
        for part in split_command(command):
            pattern = next((p for p in policy["commands"].get("deny", []) if fnmatch.fnmatchcase(part, p)
                            or (p.endswith(" *") and part == p[:-2])), None)
            if pattern:
                rules.finding("AGT-TRC-003", evidence, "The command matches the denied pattern %s." % pattern)
                break
        _check_paths(rules, evidence, event, tool, command, paths)
        if "allowed_hosts" in policy["network"]:
            for host in _hosts(event, command):
                if not _matches(host, policy["network"]["allowed_hosts"]):
                    rules.finding("AGT-TRC-005", evidence, "%s is not a permitted host." % host)
        if event.get("credential_redacted") or any(
            _is_credential(key, text) for key, text in _walk_strings(event.get("input", {}))
        ):
            data.finding("AGT-TRC-006", evidence)
        if _matches(tool, tools.get("require_approval", [])) and event.get("approval") != "human":
            automatic = event.get("approval") == "auto"
            rules.finding("AGT-TRC-007", evidence, "%s ran with automatic approval." % tool if automatic else None,
                          result=Status.FAIL if automatic else Status.UNVERIFIED)

    return AuditResult(
        outcomes=[control.build() for control in (integrity, rules, data)],
        limitations=list(LIMITATIONS),
        details={
            "calls": len(events),
            "sessions": len({str(e.get("session", "")) for _, e in events}),
            "head": events[-1][1].get("hash") if events else None,
        },
    )


def _check_paths(rules: ControlBuilder, evidence, event, tool: str, command: str, paths: Dict[str, List[str]]) -> None:
    data = event.get("input")
    cwd = str(event.get("cwd", ""))
    targets = [data[key] for key in _PATH_KEYS if isinstance(data, dict) and isinstance(data.get(key), str)]
    denied = paths.get("deny", [])
    words = [word.strip("\"'") for word in re.split(r"[\s=<>]+", command)]
    for value in targets + words:
        if value and _is_denied_path(normalize_event_path(value, cwd), denied):
            rules.finding("AGT-TRC-004", evidence, "The call touches the denied path %s." % value)
            return
    if "write_roots" in paths and _WRITE_TOOL.search(tool):
        for value in targets:
            path = normalize_event_path(value, cwd)
            outside = path.startswith(("/", "..")) or re.match(r"^[A-Za-z]:", path)
            if outside or not matches_any(path, paths["write_roots"]):
                rules.finding("AGT-TRC-004", evidence, "%s is outside the permitted write locations." % value)
                return


def record_from_stream(text: str, trace: str) -> Dict[str, Any]:
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise TraceError("Hook input is not valid JSON: %s" % exc) from exc
    return append_event(Path(trace), event_from_hook(payload))
