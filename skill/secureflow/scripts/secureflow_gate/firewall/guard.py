"""Agent hook that keeps a person in control of firewall edits.

Reads the tool call that an agent is about to make (the ``PreToolUse`` format of Claude Code) and
decides whether it may continue, needs a person, or must stop. For a confirmation the hook makes
the preview itself, so the person approves the real effect and not the agent's description.

This is a guard rail for a cooperative agent, not a sandbox: a program that hides what it does can
still write files. Use file permissions or a separate account where that matters.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence

from .edit import EditResult, prepare_edit
from .registry import detect_vendor

MATCHER = "Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit|mcp__.*"
SHELL_TOOLS = ("Bash", "PowerShell")
FILE_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
# Modes in which Claude Code can show a question. Every other mode, also a future one, is denied.
ASKING_MODES = ("default", "plan", "acceptEdits", "auto")
MAX_REASON = 5000

_CONFIRM = ("--confirm", "--allow")
_MCP_WRITE = re.compile(r"write|edit|move|delete|remove|create|append|copy|rename|replace|patch|update", re.IGNORECASE)
_MENTION = re.compile(r"(?:edit|apply)-firewall(?:.*(?:--confirm|--allow)|[^\n;|&]*[$%])|write_edit|apply_plan|prepare_edit", re.DOTALL)
_SCRIPTS = (".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs")
_NOT_CONFIGS = (".md", ".rst", ".py", ".js", ".ts", ".json", ".html", ".css")
_READERS = frozenset(
    "cat bat less more head tail grep egrep fgrep rg ls dir file stat wc diff cmp sha256sum md5sum sed awk cut sort uniq xmllint "
    "find test echo printf cd git jq get-content gc select-string get-filehash get-item get-childitem compare-object "
    "measure-object test-path type true".split()
)
_USE_EDITOR = (
    "This is a firewall configuration. Do not change it directly: write an edit request and preview it with "
    "`secureflow edit-firewall --config <file> --edits <request.json>`."
)


@dataclass(frozen=True)
class Verdict:
    decision: str  # "ask" or "deny"
    reason: str


class _Unclear(Exception):
    """The effect of the command cannot be determined by reading it."""


def review_tool_call(payload: Dict[str, Any]) -> Optional[Verdict]:
    """Return a verdict, or None when the call has nothing to do with firewall edits."""
    tool, data = payload["tool_name"], payload["tool_input"]
    if not isinstance(tool, str) or not isinstance(data, dict):
        raise ValueError("tool_name must be text and tool_input an object")
    cwd = Path(payload.get("cwd") or os.getcwd())
    if tool in SHELL_TOOLS:
        command = data["command"]
        if not isinstance(command, str):
            raise ValueError("command must be text")
        verdict = _review_command(command, cwd, tool == "PowerShell")
    elif tool in FILE_TOOLS or (tool.startswith("mcp__") and _MCP_WRITE.search(tool.split("__")[-1])):
        verdict = _review_file_tool(data, cwd)
    else:
        return None
    if verdict and verdict.decision == "ask" and payload.get("permission_mode", "default") not in ASKING_MODES:
        return Verdict("deny", _clean(
            "This step needs a person, and the current permission mode does not ask one. Do not look for another way. "
            "Show the preview to the user and ask them to run the command in their own terminal.\n\n" + verdict.reason
        ))
    return verdict and Verdict(verdict.decision, _clean(verdict.reason))


# --- file tools ----------------------------------------------------------------------------


def _review_file_tool(data: Dict[str, Any], cwd: Path) -> Optional[Verdict]:
    paths = [data[key] for key in ("file_path", "notebook_path", "path", "source", "destination") if isinstance(data.get(key), str)]
    if any(_is_config(_resolve(path, cwd)) for path in paths):
        return Verdict("deny", _USE_EDITOR)
    content = data.get("content")
    if isinstance(content, str) and not (paths and paths[0].lower().endswith(_NOT_CONFIGS)) and detect_vendor(content.encode("utf-8", "replace")):
        return Verdict("deny", _USE_EDITOR)
    return None


def _is_config(path: Path) -> bool:
    try:
        if path.suffix.lower() in _NOT_CONFIGS or not path.is_file():
            return False
        with open(str(path), "rb") as handle:
            return bool(detect_vendor(handle.read(65536)))
    except (OSError, ValueError):
        return False


def _resolve(text: str, cwd: Path) -> Path:
    drive = re.match(r"^/([a-zA-Z])/(.*)$", text) if os.name == "nt" else None
    if drive:  # Git Bash notation
        text = "%s:/%s" % drive.groups()
    return cwd / os.path.expanduser(text)


# --- commands ------------------------------------------------------------------------------


def _review_command(command: str, cwd: Path, powershell: bool) -> Optional[Verdict]:
    plain = re.sub(r"[\"'\\^`]", "", command)
    try:
        segments = list(_segments(command, powershell))
    except ValueError:  # unbalanced quotes, here-documents
        segments = []
    for index, words in enumerate(segments):
        name = next((word for word in words if word in ("edit-firewall", "apply-firewall")), "")
        if name == "edit-firewall" and any(word.split("=")[0] in _CONFIRM for word in words):
            where = _directory(segments[:index], cwd)
            others = [item for item in segments[:index] + segments[index + 1:] if item and item[0] != "cd"]
            return _review_edit(words[words.index(name) + 1:], where, bool(others))
    if _MENTION.search(plain):
        return Verdict("ask", "This command may write a firewall configuration, and its effect could not be previewed. "
                              "Approve it only if you know what it does.")
    here: Optional[Path] = cwd
    for index, words in enumerate(segments):
        here = _directory(segments[:index], cwd) or cwd
        verdict = _review_words(words, here)
        if verdict:
            return verdict
    return None


def _segments(command: str, powershell: bool) -> Iterator[List[str]]:
    """Split a command line into simple commands, each a list of words."""
    text = re.sub(r"[\\`]\r?\n", " ", command)
    if powershell:
        text = text.replace("\\", "/")  # PowerShell accepts both separators on every system
    words: List[str] = []
    for line in text.splitlines():
        lexer = shlex.shlex(line, posix=True, punctuation_chars=";|&<>()")
        lexer.whitespace_split = True
        lexer.commenters = ""
        for word in lexer:
            if word and set(word) <= set(";|&()"):
                yield words
                words = []
            else:
                words.append(word)
        yield words
        words = []


def _directory(earlier: List[List[str]], cwd: Path) -> Optional[Path]:
    """The directory after the preceding ``cd`` commands, or None if it is unknown."""
    for words in earlier:
        if words and words[0].lower() in ("cd", "pushd", "set-location", "sl"):
            if len(words) != 2 or re.search(r"[$`%*]|^-", words[1]):
                return None
            cwd = _resolve(words[1], cwd)
    return cwd


def _review_words(words: List[str], cwd: Path) -> Optional[Verdict]:
    if any(re.search(r"secureflow(-gate)?(\.py|\.exe)?$", word) for word in words[:4]):
        return None  # the other commands of SecureFlow never change their input
    reader = bool(words) and re.split(r"[\\/]", words[0])[-1].lower() in _READERS
    if reader and words[0] == "sed" and any(re.match(r"-[a-zA-Z]*i|--in-place", word) for word in words[1:]):
        reader = False
    for index, word in enumerate(words):
        path = _resolve(word, cwd)
        redirected = index > 0 and set(words[index - 1]) <= {">", "&"} and ">" in words[index - 1]
        if (not reader or redirected) and _is_config(path):
            return Verdict("ask", "This command may change the firewall configuration %s without the checks of edit-firewall. %s" % (word, _USE_EDITOR))
        if path.suffix.lower() in _SCRIPTS and not reader and _script_confirms(path):
            return Verdict("ask", "The script %s may write a firewall configuration. Read it before you approve." % word)
    return None


def _script_confirms(path: Path) -> bool:
    try:
        if not path.is_file() or path.stat().st_size > 1024 * 1024:
            return False
        return bool(_MENTION.search(path.read_text(encoding="utf-8", errors="replace")))
    except (OSError, ValueError):
        return False


# --- confirmation --------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:  # type: ignore[override]
        raise _Unclear(message)


def _arguments(words: List[str]) -> argparse.Namespace:
    parser = _Parser(add_help=False, allow_abbrev=False)
    for name in ("--config", "--edits", "--output", "--confirm", "--report", "--commands"):
        parser.add_argument(name)
    parser.add_argument("--vendor", default="auto")
    parser.add_argument("--allow", action="append", default=[])
    if ">" in " ".join(words):
        words = words[:next(index for index, word in enumerate(words) if ">" in word)]
    if any(re.search(r"[$`]|%\w+%", word) for word in words):
        raise _Unclear("it contains variables or substitutions")
    return parser.parse_args(words)


def _review_edit(words: List[str], cwd: Optional[Path], others: bool) -> Verdict:
    try:
        args = _arguments(words)
        if cwd is None or not args.config or not args.edits:
            raise _Unclear("the files cannot be determined")
        request = json.loads(_resolve(args.edits, cwd).read_text(encoding="utf-8-sig"))
        result = prepare_edit(str(_resolve(args.config, cwd)), request, args.vendor, args.allow)
    except (_Unclear, OSError, ValueError, RuntimeError) as exc:
        return Verdict("deny", "The edit could not be previewed: %s. Use one plain command with literal file names and the hash "
                               "from the preview." % str(exc).rstrip("."))
    if not result.ok:
        return Verdict("deny", "The edit is refused:\n" + "\n".join("- %s: %s" % (item["code"], item["message"]) for item in result.problems))
    if args.confirm and args.confirm.lower() != result.sha256:
        return Verdict("deny", "The hash does not belong to the current result. A file changed or the preview is old. "
                               "Make a new preview and show it to the user.")
    return Verdict("ask", _summary(result, args, others))


def _summary(result: EditResult, args: argparse.Namespace, others: bool) -> str:
    lines = ["SecureFlow made this preview from the files." if args.confirm else "The agent wants to accept a refusal (preview only)."]
    if args.confirm:
        lines.append("Writes %s. The original %s stays unchanged." % (args.output or "(no output given)", args.config))
    if others:
        lines.append("CAUTION: the command line contains other commands that are not described here.")
    if result.vdom:
        lines.append("FortiGate VDOM %s." % result.vdom)
    lines.append("Changes:")
    lines += ["- %s %s: %s" % (item["op"], item["id"], _line(item["summary"], 260)) for item in _first(result.operations, 12)]
    lines += _more(result.operations, 12)
    lines.append("Traffic that changes:" if result.impact else "Traffic that changes: none of the compared flows.")
    lines += ["- %s -> %s %s%s: %s -> %s" % (
        flow["from"], flow["to"], flow["protocol"], "/%d" % flow["port"] if flow["port"] else "", flow["before"], flow["after"],
    ) for flow in _first(result.impact, 12)]
    lines += _more(result.impact, 12)
    for title, items in (("Accepted refusal", result.waived), ("Warning", [{"message": text} for text in result.warnings])):
        lines += ["%s: %s%s" % (title, item["code"] + ": " if "code" in item else "", _line(item["message"], 300)) for item in _first(items, 6)]
        lines += _more(items, 6)
    return "\n".join(lines)


def _first(items: List[Any], limit: int) -> List[Any]:
    return items[:limit]


def _more(items: List[Any], limit: int) -> List[str]:
    return ["- ... %d more; see the full preview" % (len(items) - limit)] if len(items) > limit else []


def _line(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def _clean(text: str) -> str:
    text = "".join(char if char == "\n" or char.isprintable() else " " for char in text)
    return text if len(text) <= MAX_REASON else text[:MAX_REASON] + "\n... (shortened)"


def hook_output(verdict: Verdict) -> str:
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": verdict.decision, "permissionDecisionReason": verdict.reason,
    }})


def hook_settings(command: Sequence[str]) -> Dict[str, Any]:
    """Settings for Claude Code. The command runs without a shell, so paths need no quoting."""
    handler = {"type": "command", "command": command[0], "args": [*command[1:], "guard-firewall"], "timeout": 120, "onFailure": "block"}
    return {"hooks": {"PreToolUse": [{"matcher": MATCHER, "hooks": [handler]}]}}


__all__ = ["Verdict", "hook_output", "hook_settings", "review_tool_call"]
