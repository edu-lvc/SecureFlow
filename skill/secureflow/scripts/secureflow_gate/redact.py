"""Redaction of credential-like values in snippets and command output."""

from __future__ import annotations

import re

REDACTED = "***REDACTED***"

_KEY = (
    r"password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|"
    r"client[_-]?secret|private[_-]?key|jwt[_-]?key|signing[_-]?key|"
    r"auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token"
)

_ASSIGNMENT = re.compile(
    r"(?i)(?P<key>\b(?:" + _KEY + r")\b)(?P<keyquote>[\"']?)(?P<sep>\s*[:=]\s*)"
    r"(?P<quote>[\"']?)(?P<value>[^\"'\s,;]{4,})(?P=quote)"
)

_CONNECTION = re.compile(
    r"(?i)(?P<key>\b(?:password|pwd)\b)(?P<sep>\s*=\s*)"
    r"(?P<quote>[\"']?)(?P<value>[^;\"'\s]{3,})(?P=quote)"
)

_TOKEN = re.compile(
    r"\b("
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9_-]{16,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|"
    r"sk-(?:ant-|proj-)[A-Za-z0-9_-]{16,}|"
    r"sk-[A-Za-z0-9]{20,}|"
    r"AIza[A-Za-z0-9_-]{30,}|"
    r"npm_[A-Za-z0-9]{30,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)

_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[\s\S]*)")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}")
_SECRET_NAME = re.compile(r"(?i)(^|[_-])(" + _KEY + r"|token|auth|authorization|cookie|credentials?|pat)($|[_-])")


def contains_credential(text: str) -> bool:
    """Whether text holds a value in a recognized credential format."""
    return bool(_TOKEN.search(text) or _PEM.search(text) or _BEARER.search(text))


def is_secret_name(name: str) -> bool:
    """Whether a parameter, variable or header name denotes a credential."""
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return bool(_SECRET_NAME.search(name) or _SECRET_NAME.search(words))


def is_placeholder(value: str) -> bool:
    """Whether a configuration value is empty or refers to the environment instead of a literal."""
    text = value.strip()
    return not text or bool(re.match(r"^((bearer|basic)\s+)?(\$\{[^}]+\}|\$[A-Za-z_]\w*|%\w+%|\{env:[^}]+\}|<[^>]+>)$", text, re.IGNORECASE))


def redact_snippet(text: str) -> str:
    """Mask credential values while leaving the key and location readable."""

    if not text:
        return text

    def assignment(match: re.Match[str]) -> str:
        value = match.group("value")
        if value in (REDACTED, "***", "..."):
            return match.group(0)
        return "%s%s%s%s%s%s" % (
            match.group("key"),
            match.group("keyquote"),
            match.group("sep"),
            match.group("quote"),
            REDACTED,
            match.group("quote"),
        )

    def connection(match: re.Match[str]) -> str:
        return "%s%s%s%s" % (
            match.group("key"),
            match.group("sep"),
            "***REDACTED***",
            match.group("quote"),
        )

    result = _TOKEN.sub(REDACTED, text)
    result = _PEM.sub("-----BEGIN ***REDACTED*** PRIVATE KEY-----", result)
    result = _BEARER.sub(lambda match: "%s %s" % (match.group(1), REDACTED), result)
    result = _ASSIGNMENT.sub(assignment, result)
    result = _CONNECTION.sub(connection, result)
    return result
