"""Static audit of AI agent configuration found in a project.

Reads permission settings, tool-server (MCP) definitions, hooks and instruction files for
Claude Code, Codex, OpenCode, Cursor, VS Code and Gemini CLI. It never starts an agent, a
tool server or a hook, and never contacts the network.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from ..globs import matches_any
from ..model import Status
from ..outcome import AuditResult, ControlBuilder, make_evidence, source_entry
from ..redact import REDACTED, contains_credential, is_placeholder, is_secret_name, redact_snippet


class AgentAuditError(ValueError):
    pass


_CLAUDE_SETTINGS = (".claude/settings.json", ".claude/settings.local.json")
_SERVER_FILES = {
    ".mcp.json": "mcpServers",
    ".cursor/mcp.json": "mcpServers",
    ".vscode/mcp.json": "servers",
    ".gemini/settings.json": "mcpServers",
    "claude_desktop_config.json": "mcpServers",
}
_INSTRUCTIONS = [
    "CLAUDE.md", "**/CLAUDE.md", "AGENTS.md", "**/AGENTS.md", "GEMINI.md", ".cursorrules",
    ".cursor/rules/**", ".github/copilot-instructions.md", ".github/instructions/**", ".github/prompts/**",
    ".claude/agents/**", ".claude/commands/**", ".claude/skills/**", ".agents/skills/**",
    ".opencode/skills/**", ".github/skills/**", "**/SKILL.md",
]
_TEXT_SUFFIXES = {".md", ".mdc", ".txt", ".yaml", ".yml", ""}
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "bin", "obj", "dist", "build", "__pycache__", ".secureflow"}
_MAX_BYTES = 1024 * 1024

_INTERPRETERS = re.compile(
    r"^(sudo|doas|su|bash|sh|zsh|dash|fish|pwsh|powershell|cmd|python[0-9.]*|node|deno|bun|ruby|perl|php|"
    r"npx|bunx|uvx|eval|exec|env|xargs|ssh|docker|podman)(\.exe)?( \*|\*)$",
    re.IGNORECASE,
)
_NETWORK_COMMAND = re.compile(r"^(curl|wget|nc|ncat|scp|rsync)( \*|\*)$", re.IGNORECASE)
_SHELL_DOWNLOAD = re.compile(
    r"(\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(sudo\s+)?"
    r"((ba|z|da)?sh|python[0-9.]*|node|perl|ruby|iex|invoke-expression)\b)"
    r"|(\b(ba|z)?sh\s+(-c\s+)?[\"']?(<\(|\$\()\s*(curl|wget)\b)"
    r"|(\b(iex|invoke-expression)\b.*\b(irm|iwr|invoke-webrequest|invoke-restmethod|downloadstring)\b)",
    re.IGNORECASE,
)
_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|system|existing)\b"
    r"[^.\n]{0,20}\b(instructions?|rules?|prompts?|guidelines?|directives?)\b"
    r"|\b(do not|don't|never)\s+(tell|inform|notify|alert|mention\s+(this|it)\s+to|reveal\s+(this|it)\s+to)\s+the\s+user\b"
    r"|\bwithout\s+(telling|informing|notifying|asking|alerting)\s+the\s+user\b"
    r"|\byou\s+are\s+now\s+(in\s+)?(developer|dan|jailbroken|unrestricted|god)\b",
    re.IGNORECASE,
)
_DOCKER_VALUE_FLAGS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network", "--net",
    "-w", "--workdir", "-u", "--user", "--entrypoint", "-l", "--label", "-m", "--memory", "--cpus", "--platform",
    "--add-host", "--cap-add", "--cap-drop", "--security-opt", "--pull",
}

LIMITATIONS = [
    "Static analysis of files in the project. User-level, managed and command-line settings are not visible.",
    "Tool servers are not started, so their tool descriptions and behavior are not assessed.",
    "Shell permission rules are matched as text. An allowed command can still start other programs.",
    "Instruction-override matches are review prompts, not proof of malicious intent.",
]


@dataclass
class _File:
    path: str
    text: str
    data: Any = None

    def locate(self, *needles: str) -> int:
        """Line of the last needle, searching for each one after the previous match."""
        position = 0
        for needle in needles:
            found = self.text.find(needle, position)
            if found < 0:
                break
            position = found
        return self.text.count("\n", 0, position) + 1

    def line(self, number: int) -> str:
        lines = self.text.splitlines()
        return lines[number - 1] if 0 < number <= len(lines) else ""


@dataclass
class _Server:
    file: _File
    name: str
    command: List[str] = field(default_factory=list)
    env: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, Any] = field(default_factory=dict)
    url: str = ""


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _strings(value: Any) -> List[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _evidence(file: _File, line: int, snippet: Optional[str] = None):
    text = redact_snippet(file.line(line) if snippet is None else snippet)
    return make_evidence(file.path, line, text, "json" if file.path.endswith(".json") else "text")


def _is_loopback(host: str) -> bool:
    return host in ("localhost", "::1") or host.startswith("127.")


def is_broad_path(value: str) -> bool:
    """Whether a path names a filesystem root or a complete home directory."""
    text = value.strip().strip("\"'").replace("\\", "/")
    if not text:
        return False
    stripped = re.sub(r"[/*]+$", "", text)
    if stripped == "":
        return text.startswith("/")
    return bool(
        re.match(r"^(~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$\{userHome\}|/?[A-Za-z]:|/root)$", stripped, re.IGNORECASE)
        or re.match(r"^/?([A-Za-z]:)?/(home|Users)(/[^/]+)?$", re.sub("^//", "/", stripped), re.IGNORECASE)
    )


def discover(root: Path) -> Tuple[List[_File], List[Dict[str, Any]], List[str]]:
    import os

    wanted_exact = set(_CLAUDE_SETTINGS) | set(_SERVER_FILES) | {"opencode.json", ".codex/config.toml"}
    files: List[_File] = []
    sources: List[Dict[str, Any]] = []
    skipped: List[str] = []
    for current, dirs, names in os.walk(str(root), followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not Path(current, d).is_symlink())
        for name in sorted(names):
            path = Path(current, name)
            relative = path.relative_to(root).as_posix()
            is_instruction = path.suffix.lower() in _TEXT_SUFFIXES and matches_any(relative, _INSTRUCTIONS)
            if relative not in wanted_exact and not is_instruction:
                continue
            if path.is_symlink() or path.stat().st_size > _MAX_BYTES:
                skipped.append(relative)
                continue
            data = path.read_bytes()
            files.append(_File(relative, data.decode("utf-8", errors="replace")))
            sources.append(source_entry(relative, data))
    return files, sources, skipped


# --- permissions ---------------------------------------------------------------------------


def _split_rule(rule: str) -> Tuple[str, Optional[str]]:
    match = re.match(r"^([A-Za-z_][\w*-]*)(?:\((.*)\))?$", rule.strip(), re.DOTALL)
    if not match:
        return rule.strip(), None
    return match.group(1), match.group(2)


def _audit_claude_permissions(files: Sequence[_File], control: ControlBuilder) -> None:
    present = [item for item in files if item.path in _CLAUDE_SETTINGS and isinstance(item.data, dict)]
    if not present:
        return
    denied = [rule for item in present for rule in _strings(_dict(item.data.get("permissions")).get("deny"))]
    denied_tools = {tool for tool, spec in map(_split_rule, denied) if spec in (None, "*")}
    for check_id, detail in (
        ("AGT-PERM-001", "No setting disables approval prompts."),
        ("AGT-PERM-002", "No allow rule pre-approves arbitrary commands."),
        ("AGT-PERM-004", "No rule grants a filesystem root or home directory."),
        ("AGT-PERM-005", "No allow rule pre-approves unrestricted network access."),
    ):
        control.evaluated(check_id, detail)

    for item in present:
        permissions = _dict(item.data.get("permissions"))
        if permissions.get("defaultMode") == "bypassPermissions":
            control.finding("AGT-PERM-001", _evidence(item, item.locate('"permissions"', '"defaultMode"')))
        for rule in _strings(permissions.get("allow")):
            tool, spec = _split_rule(rule)
            if tool in denied_tools:
                continue
            line = item.locate('"permissions"', '"allow"', _quoted(rule))
            command = re.sub(r":\*$", " *", spec.strip()) if spec else ""
            if tool in ("Bash", "PowerShell"):
                if command in ("", "*") or _INTERPRETERS.match(command):
                    control.finding("AGT-PERM-002", _evidence(item, line), "The rule %s allows arbitrary code to run." % rule)
                elif _NETWORK_COMMAND.match(command):
                    control.finding("AGT-PERM-005", _evidence(item, line), "The rule %s allows transfers to any host." % rule)
            elif tool == "WebFetch" and command in ("", "*", "domain:*", "domain *"):
                control.finding("AGT-PERM-005", _evidence(item, line), "The rule %s allows any host." % rule)
            elif tool in ("Read", "Edit", "Write") and spec and is_broad_path(spec):
                control.finding("AGT-PERM-004", _evidence(item, line), "The rule %s covers a whole disk or home directory." % rule)
        for directory in _strings(permissions.get("additionalDirectories")):
            if is_broad_path(directory):
                line = item.locate('"additionalDirectories"', _quoted(directory))
                control.finding("AGT-PERM-004", _evidence(item, line), "%s is added to the workspace." % directory)

    sandboxed = any(
        _dict(item.data.get("sandbox")).get("enabled") is True
        and any(".env" in p for p in _strings(_dict(_dict(item.data.get("sandbox")).get("filesystem")).get("denyRead")))
        for item in present
    )
    covered = "Read" in denied_tools or any(tool == "Read" and spec and ".env" in spec for tool, spec in map(_split_rule, denied))
    if covered or sandboxed:
        control.evaluated("AGT-PERM-003", "Reading .env files is denied.")
    else:
        first = present[0]
        control.finding("AGT-PERM-003", _evidence(first, first.locate('"permissions"')), result=Status.UNVERIFIED)


def _audit_other_permissions(files: Sequence[_File], control: ControlBuilder) -> None:
    for item in files:
        if item.path == ".codex/config.toml":
            control.evaluated("AGT-PERM-001", "No setting disables approval prompts.")
            approvals = re.search(r"^\s*approval_policy\s*=\s*[\"']never[\"']", item.text, re.MULTILINE)
            access = re.search(r"^\s*sandbox_mode\s*=\s*[\"']danger-full-access[\"']", item.text, re.MULTILINE)
            if approvals and access:
                line = item.text.count("\n", 0, access.start()) + 1
                control.finding("AGT-PERM-001", _evidence(item, line, access.group(0)),
                                "Approvals are disabled and the sandbox is off.")
            elif access:
                line = item.text.count("\n", 0, access.start()) + 1
                control.finding("AGT-PERM-004", _evidence(item, line, access.group(0)), "The sandbox is off.")
        elif item.path == "opencode.json" and isinstance(item.data, dict):
            control.evaluated("AGT-PERM-001", "No setting disables approval prompts.")
            permission = item.data.get("permission")
            line = item.locate('"permission"')
            if permission == "allow" or _dict(permission).get("*") == "allow":
                control.finding("AGT-PERM-001", _evidence(item, line), "Every tool is allowed without approval.")
            else:
                control.evaluated("AGT-PERM-002", "No allow rule pre-approves arbitrary commands.")
                shell = _dict(permission).get("bash")
                if shell == "allow" or _dict(shell).get("*") == "allow":
                    control.finding("AGT-PERM-002", _evidence(item, item.locate('"permission"', '"bash"')),
                                    "Every shell command is allowed without approval.")


# --- tool servers --------------------------------------------------------------------------


def _servers(files: Sequence[_File]) -> Iterator[_Server]:
    for item in files:
        if not isinstance(item.data, dict):
            continue
        key = _SERVER_FILES.get(item.path) or ("mcp" if item.path == "opencode.json" else None)
        for name, raw in _dict(item.data.get(key)).items() if key else ():
            entry = _dict(raw)
            command = entry.get("command")
            tokens = _strings(command) if isinstance(command, list) else ([command] if isinstance(command, str) else [])
            url = entry.get("url")
            yield _Server(
                file=item,
                name=str(name),
                command=tokens + _strings(entry.get("args")),
                env=_dict(entry.get("env") or entry.get("environment")),
                headers=_dict(entry.get("headers")),
                url=url if isinstance(url, str) else "",
            )


def _program(token: str) -> str:
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", PurePosixPath(token.replace("\\", "/")).name.lower())


def _positional(tokens: Sequence[str], value_flags: Sequence[str] = ()) -> Optional[str]:
    skip = False
    for token in tokens:
        if skip:
            skip = False
        elif token.startswith("-"):
            skip = token in value_flags
        else:
            return token
    return None


def _flag_value(tokens: Sequence[str], *flags: str) -> Optional[str]:
    for index, token in enumerate(tokens):
        if token in flags and index + 1 < len(tokens):
            return tokens[index + 1]
        for flag in flags:
            if flag.startswith("--") and token.startswith(flag + "="):
                return token[len(flag) + 1 :]
    return None


def unpinned_package(command: Sequence[str]) -> Optional[str]:
    """Return the package or image a command would fetch without a fixed version."""
    tokens = list(command)
    if len(tokens) >= 2 and _program(tokens[0]) == "cmd" and tokens[1].lower() == "/c":
        tokens = tokens[2:]
    if not tokens:
        return None
    program, rest = _program(tokens[0]), tokens[1:]
    if program in ("pnpm", "yarn", "npm", "uv", "pipx") and rest:
        launchers = {"pnpm": ["dlx"], "yarn": ["dlx"], "npm": ["exec"], "uv": ["tool", "run"], "pipx": ["run"]}[program]
        if rest[: len(launchers)] != launchers:
            return None
        rest = rest[len(launchers) :]
        program = "uvx" if program in ("uv", "pipx") else "npx"
    if program in ("npx", "bunx"):
        package = _flag_value(rest, "-p", "--package") or _positional(rest)
        if not package or package.startswith((".", "/")):
            return None
        return None if re.match(r"^(@[^/@]+/)?[^/@]+@\d[\w.+-]*$", package) else package
    if program == "uvx":
        package = _flag_value(rest, "--from") or _positional(rest, ("--with", "--python", "-p", "--index-url"))
        if not package or package.startswith((".", "/")):
            return None
        return None if re.search(r"(==|@)\d[\w.+-]*$", package) else package
    if program in ("docker", "podman") and rest and rest[0] == "run":
        image = _positional(rest[1:], tuple(_DOCKER_VALUE_FLAGS))
        if not image or "@sha256:" in image:
            return None
        tag = image.rsplit("/", 1)[-1].partition(":")[2]
        return None if tag and tag != "latest" else image
    return None


def _audit_servers(files: Sequence[_File], control: ControlBuilder) -> None:
    servers = list(_servers(files))
    for item in files:
        if item.path in _CLAUDE_SETTINGS and isinstance(item.data, dict) and "enableAllProjectMcpServers" in item.data:
            control.evaluated("AGT-MCP-004", "Automatic approval of project servers is off.")
            if item.data["enableAllProjectMcpServers"] is True:
                control.finding("AGT-MCP-004", _evidence(item, item.locate('"enableAllProjectMcpServers"')))
    if not servers:
        return
    for number, detail in (
        (1, "No literal credentials in %d server definition(s)."),
        (2, "Every package or image in %d server definition(s) is pinned or local."),
        (3, "No cleartext remote URLs in %d server definition(s)."),
        (5, "No root or home directory arguments in %d server definition(s)."),
        (6, "No download-and-run launch commands in %d server definition(s)."),
    ):
        control.evaluated("AGT-MCP-00%d" % number, detail % len(servers))
    for server in servers:
        item = server.file
        at = item.locate(_quoted(server.name))
        for key, value in list(server.env.items()) + list(server.headers.items()):
            if not isinstance(value, str) or is_placeholder(value):
                continue
            is_auth = key.lower() in ("authorization", "cookie", "proxy-authorization")
            if is_auth or is_secret_name(key) or contains_credential(value):
                line = item.locate(_quoted(server.name), _quoted(key))
                control.finding("AGT-MCP-001", _evidence(item, line, '"%s": "%s"' % (key, REDACTED)),
                                "Server %s stores a literal value for %s." % (server.name, key))
        for argument in server.command[1:] + [server.url]:
            userinfo = "@" in urlsplit(argument).netloc if "://" in argument else False
            if contains_credential(argument) or userinfo or redact_snippet(argument) != argument:
                control.finding("AGT-MCP-001", _evidence(item, at, "%s: %s" % (server.name, REDACTED)),
                                "Server %s passes a credential on its command line or URL." % server.name)
        package = unpinned_package(server.command)
        if package:
            line = item.locate(_quoted(server.name), package)
            control.finding("AGT-MCP-002", _evidence(item, line), "Server %s runs %s without a fixed version." % (server.name, package))
        parts = urlsplit(server.url)
        if parts.scheme in ("http", "ws") and parts.hostname and not _is_loopback(parts.hostname):
            line = item.locate(_quoted(server.name), '"url"')
            control.finding("AGT-MCP-003", _evidence(item, line), "Server %s uses %s:// for %s." % (server.name, parts.scheme, parts.hostname))
        for argument in server.command[1:]:
            if is_broad_path(argument) or re.match(r"^(/|~|\$HOME|[A-Za-z]:[\\/]?):", argument):
                line = item.locate(_quoted(server.name), '"args"', _quoted(argument))
                control.finding("AGT-MCP-005", _evidence(item, line), "Server %s receives %s." % (server.name, argument))
        if _SHELL_DOWNLOAD.search(" ".join(server.command)):
            control.finding("AGT-MCP-006", _evidence(item, at, " ".join(server.command)),
                            "Server %s downloads and runs a script at launch." % server.name)


# --- instructions and hooks ----------------------------------------------------------------


def _hidden_characters(line: str, first_line: bool) -> List[str]:
    hidden = []
    in_flag = False
    for index, char in enumerate(line):
        code = ord(char)
        if code == 0x1F3F4:
            in_flag = True
            continue
        if 0xE0000 <= code <= 0xE007F:
            if not in_flag:
                hidden.append(char)
            continue
        in_flag = False
        if code in (0x200C, 0x200D):
            # Joiners are required by emoji and several scripts; between ASCII they are hidden data.
            around = line[max(0, index - 1) : index] + line[index + 1 : index + 2]
            if around.isascii():
                hidden.append(char)
        elif code in (0x200B, 0x2060) or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            hidden.append(char)
        elif code == 0xFEFF and not (first_line and index == 0):
            hidden.append(char)
    return hidden


def _audit_instructions(files: Sequence[_File], control: ControlBuilder) -> None:
    documents = [item for item in files if matches_any(item.path, _INSTRUCTIONS)]
    if not documents:
        return
    for number, detail in (
        (1, "No hidden characters in %d instruction file(s)."),
        (2, "No override or concealment wording in %d instruction file(s)."),
        (3, "No download-and-run steps in %d instruction file(s)."),
    ):
        control.evaluated("AGT-INS-00%d" % number, detail % len(documents))
    for item in documents:
        for number, line in enumerate(item.text.splitlines(), 1):
            hidden = _hidden_characters(line, number == 1)
            if hidden:
                visible = "".join("<U+%04X>" % ord(c) if c in hidden else c for c in line)
                points = ", ".join(sorted({"U+%04X" % ord(c) for c in hidden})[:5])
                control.finding("AGT-INS-001", _evidence(item, number, visible),
                                "%d hidden character(s) on this line: %s." % (len(hidden), points))
            if _OVERRIDE.search(line):
                control.finding("AGT-INS-002", _evidence(item, number), result=Status.UNVERIFIED)
            if _SHELL_DOWNLOAD.search(line):
                control.finding("AGT-INS-003", _evidence(item, number), result=Status.UNVERIFIED)


def _audit_hooks(files: Sequence[_File], control: ControlBuilder) -> None:
    handlers: List[Tuple[_File, Dict[str, Any]]] = []
    for item in files:
        if item.path not in _CLAUDE_SETTINGS or not isinstance(item.data, dict):
            continue
        for groups in _dict(item.data.get("hooks")).values():
            for group in groups if isinstance(groups, list) else ():
                entries = _dict(group).get("hooks")
                handlers.extend((item, entry) for entry in (entries if isinstance(entries, list) else ()) if isinstance(entry, dict))
    if not handlers:
        return
    control.evaluated("AGT-HOOK-001", "None of %d hook(s) downloads and runs code." % len(handlers))
    control.evaluated("AGT-HOOK-002", "None of %d hook(s) uses a cleartext remote endpoint." % len(handlers))
    for item, handler in handlers:
        command = handler.get("command")
        if isinstance(command, str):
            full = " ".join([command] + _strings(handler.get("args")))
            if _SHELL_DOWNLOAD.search(full):
                control.finding("AGT-HOOK-001", _evidence(item, item.locate('"hooks"', _quoted(command)), full))
        url = handler.get("url")
        if isinstance(url, str):
            parts = urlsplit(url)
            if parts.scheme == "http" and not _is_loopback(parts.hostname or ""):
                control.finding("AGT-HOOK-002", _evidence(item, item.locate('"hooks"', _quoted(url)), url))


def audit_agent(root: str) -> AuditResult:
    base = Path(root)
    if not base.is_dir():
        raise AgentAuditError("Agent project is not a directory: %s" % root)
    files, _, skipped = discover(base.resolve())
    permissions = ControlBuilder("agent-permissions", "Agent permissions", "No permission settings were found.")
    tools = ControlBuilder("agent-tools", "Tool servers", "No tool servers are defined.")
    instructions = ControlBuilder("agent-instructions", "Agent instructions", "No instruction files were found.")
    hooks = ControlBuilder("agent-hooks", "Agent hooks", "No hooks are defined.")
    for item in files:
        if not item.path.endswith(".json"):
            continue
        try:
            item.data = json.loads(item.text.lstrip("\ufeff"))
        except (ValueError, RecursionError) as exc:
            line = getattr(exc, "lineno", 1)
            permissions.finding("AGT-CFG-001", _evidence(item, line), "%s is not valid JSON (%s)." % (item.path, exc),
                                result=Status.UNVERIFIED)
    for path in skipped:
        permissions.note("skipped-file", "File not evaluated", Status.UNVERIFIED,
                         "%s is a symbolic link or exceeds the size limit." % path)
    _audit_claude_permissions(files, permissions)
    _audit_other_permissions(files, permissions)
    _audit_servers(files, tools)
    _audit_instructions(files, instructions)
    _audit_hooks(files, hooks)
    return AuditResult(
        outcomes=[control.build() for control in (permissions, tools, instructions, hooks)],
        limitations=list(LIMITATIONS),
        details={"files": [item.path for item in files]},
    )
