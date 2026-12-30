"""pfSense adapter: XML configuration exports. It never connects to a live device."""

from __future__ import annotations

from typing import List, Tuple

from ..model import ControlOutcome
from .analyzer import analyze_firewall, control_ids
from .ir import Firewall
from .model import ConfigParseError, FirewallConfig, redact_config_snippet
from .pf import PfAdapter, parse_xml

__all__ = ["PfSenseParseError", "analyze_pfsense", "build", "control_ids", "parse_pfsense", "redact_config_snippet"]


class PfSenseParseError(ConfigParseError):
    pass


def parse_pfsense(path: str) -> FirewallConfig:
    return parse_xml(path, "pfsense", PfSenseParseError)


def build(config: FirewallConfig) -> Firewall:
    return PfAdapter(config).build()


def analyze_pfsense(config: FirewallConfig) -> List[Tuple[str, ControlOutcome]]:
    return analyze_firewall(build(config))
