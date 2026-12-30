"""Parser for the FortiOS configuration language that keeps source positions.

Positions let the editor change one statement and leave every other byte untouched.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ..model import Evidence
from .model import ConfigParseError, FirewallError

_LINE = re.compile(r'(?P<body>(?:"(?:\\.|[^"\\])*"|\\.|[^"\n\\])*)(?P<eol>\n|$)', re.DOTALL)
_WORD = re.compile(r'(?:"(?:\\.|[^"\\])*"|\\.|[^\s"\\])+', re.DOTALL)
_ESCAPE = re.compile(r"\\(.)", re.DOTALL)
_SECRET = re.compile(
    r"(?im)^(?P<head>[ \t]*(?:set|append)[ \t]+(?P<key>[\w-]+)[ \t]+)(?P<value>(?:\"(?:\\.|[^\"\\])*\"|\\.|[^\"\n\\])+)", re.DOTALL
)
_SECRET_KEY = re.compile(
    r"(?i)passw(or)?d|passwd|secret|psk|private|token|passphrase|credential|(^|-)key($|-)|auth-pwd|priv-pwd|community|^certificate$"
)


@dataclass(eq=False)
class Setting:
    name: str
    values: List[str]
    spans: List[Tuple[int, int]]  # every statement that sets this name


@dataclass(eq=False)
class Block:
    """A ``config`` section or an ``edit`` entry."""

    kind: str
    name: str
    start: int
    line: int
    parent: Optional["Block"] = None
    end: int = 0
    body: int = 0  # position after the opening line
    close: int = 0  # position of the closing keyword line
    settings: Dict[str, Setting] = field(default_factory=dict)
    children: List["Block"] = field(default_factory=list)
    moves: List[Tuple[str, str, str]] = field(default_factory=list)

    def get(self, name: str, default: str = "") -> str:
        setting = self.settings.get(name)
        return " ".join(setting.values) if setting and setting.values else default

    def values(self, name: str) -> List[str]:
        setting = self.settings.get(name)
        return list(setting.values) if setting else []

    @property
    def entries(self) -> List["Block"]:
        """``edit`` entries in effective order, after any ``move`` statements."""
        result = [child for child in self.children if child.kind == "edit"]
        for name, where, other in self.moves:
            item = next((e for e in result if e.name == name), None)
            anchor = next((e for e in result if e.name == other), None)
            if item is None or anchor is None or item is anchor:
                continue
            result.remove(item)
            result.insert(result.index(anchor) + (where == "after"), item)
        return result


def unquote(word: str) -> str:
    parts = re.split(r'("(?:\\.|[^"\\])*")', word)
    return "".join(_ESCAPE.sub(r"\1", p[1:-1] if len(p) > 1 and p[0] == p[-1] == '"' else p) for p in parts)


def parse_blocks(text: str) -> Block:
    root = Block("root", "", 0, 1)
    current = root
    position = 0
    line = 1
    while position < len(text):
        start = position
        stripped = start
        while stripped < len(text) and text[stripped] in " \t\r":
            stripped += 1
        if text.startswith("#", stripped):
            newline = text.find("\n", stripped)
            position = len(text) if newline < 0 else newline + 1
            line += 1
            continue
        match = _LINE.match(text, position)
        if match is None or match.end() == position:
            raise ConfigParseError("Unterminated quoted value at line %d." % line)
        position = match.end()
        words = [unquote(word) for word in _WORD.findall(match.group("body"))]
        here = line
        line += match.group(0).count("\n")
        if not words:
            continue
        verb, rest = words[0], words[1:]
        if verb == "config":
            block = Block("config", " ".join(rest), start, here, current, body=position)
            current.children.append(block)
            current = block
        elif verb == "edit":
            if current.kind == "edit" and current.parent is not None and current.parent.name == "vdom":
                current.close = current.end = start  # "edit" of the next VDOM without "next"
                current = current.parent
            if current.kind != "config" or len(rest) != 1:
                raise ConfigParseError("Unexpected edit statement at line %d." % here)
            block = Block("edit", rest[0], start, here, current, body=position)
            current.children.append(block)
            current = block
        elif verb == "next":
            if current.kind != "edit" or current.parent is None:
                raise ConfigParseError("Unexpected next statement at line %d." % here)
            current.close, current.end = start, position
            current = current.parent
        elif verb == "end":
            if current.kind == "edit" and current.parent is not None:
                current.close = current.end = start
                current = current.parent
            if current.kind != "config" or current.parent is None:
                raise ConfigParseError("Unexpected end statement at line %d." % here)
            current.close, current.end = start, position
            current = current.parent
        elif verb in ("set", "append") and rest:
            known = current.settings.get(rest[0])
            spans = (known.spans if known is not None else []) + [(start, position)]
            values = (known.values if known is not None and verb == "append" else []) + rest[1:]
            current.settings[rest[0]] = Setting(rest[0], values, spans)
        elif verb == "unset" and rest:
            current.settings.pop(rest[0], None)
        elif verb == "move" and len(rest) == 3 and rest[1] in ("before", "after"):
            current.moves.append((rest[0], rest[1], rest[2]))
    if current is not root:
        raise ConfigParseError('Section "%s" opened at line %d is never closed.' % (current.name, current.line))
    root.end = root.close = len(text)
    return root


def redact_fortios(text: str) -> str:
    def mask(match: "re.Match[str]") -> str:
        value = match.group("value")
        if _SECRET_KEY.search(match.group("key")) or value.lstrip().startswith("ENC ") or "-----BEGIN" in value:
            return match.group("head") + "***REDACTED***"
        return match.group(0)

    return _SECRET.sub(mask, text)


class FortiConfig:
    """A parsed FortiOS configuration with the evidence helpers the auditor needs."""

    vendor = "fortigate"

    def __init__(self, path: str, text: str, data: Optional[bytes] = None, vdom: str = "") -> None:
        self.path, self.text = path, text
        self._data = data
        self.root = parse_blocks(text)
        header = re.match(r"#config-version=\w+?-(\d+\.\d+(?:\.\d+)?)", text)
        self.version: Optional[str] = header.group(1) if header else None
        self.vdoms = list(dict.fromkeys(entry.name for child in self.root.children if child.name == "vdom" for entry in child.children))
        if vdom and not self.vdoms:
            raise FirewallError("This configuration has no VDOMs; leave the VDOM out.")
        if vdom and vdom not in self.vdoms:
            raise FirewallError('No VDOM "%s" in this configuration. Available: %s.' % (vdom, ", ".join(self.vdoms)))
        if not vdom and len(self.vdoms) > 1:
            raise FirewallError(
                "This configuration has several VDOMs (%s). Each one is a separate firewall: choose one with --vdom."
                % ", ".join(self.vdoms)
            )
        self.vdom = vdom or next(iter(self.vdoms), "")

    @property
    def _raw(self) -> bytes:
        return self._data if self._data is not None else self.text.encode("utf-8")

    @property
    def abspath(self) -> str:
        return str(Path(self.path).resolve())

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self._raw).hexdigest()

    @property
    def size(self) -> int:
        return len(self._raw)

    @property
    def hostname(self) -> str:
        return next((b.get("hostname") for b in self.sections("system global") if b.get("hostname")), "")

    @property
    def domain(self) -> str:
        return next((b.get("domain") for b in self.sections("system dns") if b.get("domain")), "")

    def scopes(self) -> Iterator[Block]:
        yield self.root
        for child in self.root.children:
            if child.name == "global":
                yield child
            elif child.name == "vdom":
                for entry in child.children:
                    if entry.name == self.vdom:
                        yield entry

    def sections(self, name: str) -> List[Block]:
        return [child for scope in self.scopes() for child in scope.children if child.kind == "config" and child.name == name]

    def entries(self, name: str) -> List[Block]:
        return [entry for section in self.sections(name) for entry in section.entries]

    def locator(self, node: Block) -> str:
        parts = []
        current: Optional[Block] = node
        while current is not None and current.kind != "root":
            parts.append("%s %s" % (current.kind, current.name))
            current = current.parent
        return "/".join(reversed(parts)) or "."

    def evidence(self, node: Any, snippet: Optional[str] = None) -> Evidence:
        if snippet is None:
            # The root block stands for "something is missing": quoting the file would not help.
            snippet = "" if node.kind == "root" else self.text[node.start : node.end]
        lines = [line.strip() for line in redact_fortios(snippet).splitlines()]
        shown = " ; ".join(line for line in lines if line)
        shown = shown if len(shown) <= 300 else shown[:297] + "..."
        return Evidence(
            path=self.path,
            line=node.line,
            column=1,
            snippet=shown,
            snippet_sha256=hashlib.sha256(shown.encode("utf-8")).hexdigest(),
            language="fortios",
        )


def parse_fortios(path: str, vdom: str = "") -> FortiConfig:
    config_path = Path(path)
    if not config_path.is_file():
        raise FirewallError("Configuration file not found: %s" % path)
    return fortios_config(path, config_path.read_bytes(), vdom)


def fortios_config(path: str, data: bytes, vdom: str = "") -> FortiConfig:
    text = data.decode("utf-8-sig", errors="replace")
    config = FortiConfig(path, text, data, vdom)
    if not config.root.children:
        raise ConfigParseError("%s contains no FortiOS configuration sections." % path)
    return config


def list_vdoms(data: bytes) -> List[str]:
    """Names of the VDOMs in a backup, in file order."""
    root = parse_blocks(data.decode("utf-8-sig", errors="replace"))
    return list(dict.fromkeys(entry.name for child in root.children if child.name == "vdom" for entry in child.children))
