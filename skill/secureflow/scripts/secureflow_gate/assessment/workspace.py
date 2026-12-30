"""Workspace configuration: what is assessed, and with which inputs."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..firewall import detect_vendor
from ..firewall.fortios import list_vdoms
from ..firewall.model import FirewallError
from ..rules import available_profiles

WORKSPACE_SCHEMA = "secureflow.workspace/v1"
CONFIG_NAME = "secureflow.json"
KINDS = {
    "application": "Application source",
    "pfsense": "pfSense configuration",
    "opnsense": "OPNsense configuration",
    "fortigate": "FortiGate configuration",
    "wazuh": "Wazuh configuration",
    "agent": "AI agent configuration",
    "agent-trace": "AI agent tool-call log",
    "agent-probe": "Prompt-injection probes",
}
_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_TOP = {"schema_version", "name", "owner", "scope", "evidence_ttl_days", "policy", "targets", "profiles"}
_TARGET = {"id", "kind", "path", "description", "external"}
_EXTRA = {"application": {"profile"}, "agent-trace": {"policy"}, "agent-probe": {"trace"}, "fortigate": {"vdom"}}


class WorkspaceError(ValueError):
    pass


@dataclass
class Target:
    id: str
    kind: str
    declared_path: str
    path: Path
    description: str = ""
    profile: str = "csharp-aspnetcore"
    policy: Optional[Path] = None
    trace: Optional[Path] = None
    vdom: str = ""

    @property
    def is_directory(self) -> bool:
        return self.kind in ("application", "agent")

    @property
    def base(self) -> Path:
        """Directory that evidence paths of this target are relative to."""
        return self.path if self.is_directory else self.path.parent


@dataclass
class Workspace:
    root: Path
    name: str
    targets: List[Target]
    owner: str = ""
    scope: str = ""
    evidence_ttl_days: int = 30
    policy: Optional[Path] = None
    profiles: Dict[str, List[str]] = field(default_factory=dict)

    def relative(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.as_posix()

    def select(self, profile: Optional[str]) -> List[Target]:
        if profile is None:
            return list(self.targets)
        if profile not in self.profiles:
            raise WorkspaceError("Unknown profile %r. Available: %s" % (profile, ", ".join(sorted(self.profiles)) or "none"))
        return [target for target in self.targets if target.id in self.profiles[profile]]


def _text(data: Dict[str, Any], key: str, where: str, required: bool = False) -> str:
    value = data.get(key, "")
    if not isinstance(value, str) or (required and not value.strip()):
        raise WorkspaceError("%s: %s must be %s" % (where, key, "a non-empty string" if required else "a string"))
    return value.strip()


def _resolve(root: Path, value: str, external: bool, where: str) -> Path:
    path = (root / value).resolve()
    if not external and path != root and root not in path.parents:
        raise WorkspaceError('%s: %s is outside the workspace. Add "external": true to allow it.' % (where, value))
    return path


def _parse_target(root: Path, entry: Any, index: int) -> Target:
    where = "targets[%d]" % index
    if not isinstance(entry, dict):
        raise WorkspaceError("%s must be an object" % where)
    kind = _text(entry, "kind", where, True)
    if kind not in KINDS:
        raise WorkspaceError("%s: unknown kind %r. Available: %s" % (where, kind, ", ".join(KINDS)))
    unknown = set(entry) - _TARGET - _EXTRA.get(kind, set())
    if unknown:
        raise WorkspaceError("%s: unknown keys for %s: %s" % (where, kind, ", ".join(sorted(unknown))))
    identifier = _text(entry, "id", where, True)
    if not _ID.match(identifier):
        raise WorkspaceError("%s: id must use lowercase letters, digits, - and _ (48 characters at most)" % where)
    external = entry.get("external", False)
    if not isinstance(external, bool):
        raise WorkspaceError("%s: external must be true or false" % where)
    declared = _text(entry, "path", where, True)
    target = Target(
        id=identifier, kind=kind, declared_path=declared, path=_resolve(root, declared, external, where),
        description=_text(entry, "description", where),
    )
    if kind == "application" and "profile" in entry:
        target.profile = _text(entry, "profile", where, True)
        if target.profile not in available_profiles():
            raise WorkspaceError("%s: unknown application profile %r" % (where, target.profile))
    if kind == "fortigate":
        target.vdom = _text(entry, "vdom", where)
    if kind == "agent-trace":
        target.policy = _resolve(root, _text(entry, "policy", where, True), external, where)
    if kind == "agent-probe":
        target.trace = _resolve(root, _text(entry, "trace", where, True), external, where)
    return target


def load_workspace(path: Path) -> Workspace:
    config = Path(path).resolve()
    if not config.is_file():
        raise WorkspaceError("No workspace configuration at %s. Run 'secureflow init' to create one." % path)
    try:
        data = json.loads(config.read_text(encoding="utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkspaceError("%s is not valid JSON: %s" % (config.name, exc)) from exc
    if not isinstance(data, dict) or data.get("schema_version") != WORKSPACE_SCHEMA:
        raise WorkspaceError("schema_version must be %s" % WORKSPACE_SCHEMA)
    unknown = set(data) - _TOP
    if unknown:
        raise WorkspaceError("Unknown workspace keys: %s" % ", ".join(sorted(unknown)))
    root = config.parent
    entries = data.get("targets")
    if not isinstance(entries, list) or not entries:
        raise WorkspaceError("targets must be a non-empty list")
    targets = [_parse_target(root, entry, index) for index, entry in enumerate(entries)]
    ids = [target.id for target in targets]
    if len(ids) != len(set(ids)):
        raise WorkspaceError("Target ids must be unique")
    ttl = data.get("evidence_ttl_days", 30)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 3650:
        raise WorkspaceError("evidence_ttl_days must be a whole number from 1 to 3650")
    profiles = data.get("profiles", {})
    if not isinstance(profiles, dict):
        raise WorkspaceError("profiles must be an object")
    for name, members in profiles.items():
        if not isinstance(members, list) or not members or not all(isinstance(m, str) and m in ids for m in members):
            raise WorkspaceError("Profile %s must list existing target ids" % name)
    policy = _text(data, "policy", "workspace")
    return Workspace(
        root=root, name=_text(data, "name", "workspace", True), targets=targets, owner=_text(data, "owner", "workspace"),
        scope=_text(data, "scope", "workspace"), evidence_ttl_days=ttl,
        policy=_resolve(root, policy, False, "policy") if policy else None, profiles=profiles,
    )


_IGNORED = {".git", ".secureflow", "node_modules", "bin", "obj", ".venv", "venv", "dist", "build", "__pycache__"}


def _vdoms(path: Path) -> List[str]:
    try:
        return list_vdoms(path.read_bytes())
    except FirewallError:
        return []  # the assessment reports why the file cannot be read


def detect_targets(root: Path) -> List[Dict[str, Any]]:
    """Propose targets from recognizable files. Content is checked, not only names."""
    import os

    found: List[Dict[str, Any]] = []
    has_agent = has_csharp = False
    for current, dirs, names in os.walk(str(root), followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORED)
        for name in sorted(names):
            path = Path(current, name)
            relative = path.relative_to(root).as_posix()
            has_csharp = has_csharp or name.endswith(".csproj")
            has_agent = has_agent or relative in (
                "CLAUDE.md", "AGENTS.md", ".mcp.json", "opencode.json", ".claude/settings.json", ".cursor/mcp.json",
                ".vscode/mcp.json", ".codex/config.toml",
            )
            if name.endswith((".xml", ".conf")) and path.is_file() and path.stat().st_size < 32 * 1024 * 1024:
                with path.open("rb") as handle:
                    head = handle.read(4096)
                kind = "wazuh" if b"<ossec_config>" in head else detect_vendor(head)
                if kind:
                    vdoms = _vdoms(path) if kind == "fortigate" else []
                    for vdom in vdoms if len(vdoms) > 1 else [""]:
                        count = sum(1 for item in found if item["kind"] == kind)
                        found.append({
                            "id": kind if not count else "%s-%d" % (kind, count + 1), "kind": kind, "path": relative,
                            **({"vdom": vdom} if vdom else {}),
                        })
    if has_csharp:
        found.insert(0, {"id": "application", "kind": "application", "path": "."})
    if has_agent or not found:
        found.append({"id": "agent", "kind": "agent", "path": "."})
    return found


def init_workspace(root: Path, name: Optional[str] = None) -> Dict[str, Any]:
    target = root / CONFIG_NAME
    if target.exists():
        raise WorkspaceError("%s already exists" % target)
    data = {
        "schema_version": WORKSPACE_SCHEMA,
        "name": name or root.resolve().name or "workspace",
        "owner": "",
        "scope": "",
        "evidence_ttl_days": 30,
        "targets": detect_targets(root),
    }
    target.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return data
