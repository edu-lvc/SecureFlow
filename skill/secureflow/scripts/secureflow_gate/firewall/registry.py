"""Vendor detection and the entry point that turns a file into the neutral model."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Dict, Tuple

from . import fortigate, opnsense, pfsense
from .ir import Firewall
from .model import FirewallError

_VENDORS: Dict[str, Tuple[str, Callable[[str], Any], Callable[[Any], Firewall]]] = {
    "pfsense": ("pfSense", pfsense.parse_pfsense, pfsense.build),
    "opnsense": ("OPNsense", opnsense.parse_opnsense, opnsense.build),
    "fortigate": ("FortiGate", fortigate.parse_fortigate, fortigate.build),
}
VENDORS = tuple(_VENDORS)
_XML_ROOT = re.compile(r"^(?:\s|<\?.*?\?>|<!--.*?-->|<!DOCTYPE[^>]*>)*<([\w.-]+)", re.DOTALL)


def product_name(vendor: str) -> str:
    return _VENDORS[vendor][0]


def detect_vendor(data: bytes) -> str:
    """Return the vendor of a configuration, or an empty string."""
    head = data[:65536].decode("utf-8-sig", errors="replace")
    root = _XML_ROOT.match(head)
    if root:
        return root.group(1) if root.group(1) in ("pfsense", "opnsense") else ""
    if head.startswith("#config-version=F") or re.search(r"(?m)^config (system|firewall|vdom|global)\b", head):
        return "fortigate"
    return ""


def load_firewall(path: str, vendor: str = "auto") -> Firewall:
    if vendor == "auto":
        if not Path(path).is_file():
            raise FirewallError("Configuration file not found: %s" % path)
        with open(path, "rb") as handle:
            vendor = detect_vendor(handle.read(65536))
        if not vendor:
            raise FirewallError(
                "Could not recognize the firewall configuration in %s. Supported: %s."
                % (path, ", ".join(name for name, _, _ in _VENDORS.values()))
            )
    if vendor not in _VENDORS:
        raise FirewallError("Unsupported firewall vendor: %s" % vendor)
    _, parse, build = _VENDORS[vendor]
    return build(parse(path))
