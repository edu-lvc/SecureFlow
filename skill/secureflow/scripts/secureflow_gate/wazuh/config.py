"""Static audit of a Wazuh 4.x ``ossec.conf`` (manager or agent).

Reads the file only. It does not contact a manager, an agent or the Wazuh API. Defaults
follow the Wazuh 4.14 reference.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from ..firewall.model import FirewallConfig as XmlDocument
from ..model import Status
from ..outcome import AuditResult, ControlBuilder, read_input

LIMITATIONS = [
    "Static analysis of one ossec.conf. Centralized agent.conf, internal options and runtime state are not visible.",
    "Settings that are absent are judged by the defaults of the Wazuh 4.14 reference; other versions may differ.",
    "Wazuh 5.x manager configuration uses a different layout and is not supported.",
]


class WazuhConfigError(ValueError):
    pass


class _Config:
    def __init__(self, document: XmlDocument) -> None:
        self.document = document
        self.blocks = document.root.findall("ossec_config")

    def sections(self, *names: str) -> List[ET.Element]:
        return [child for block in self.blocks for child in block if child.tag in names]

    def value(self, sections: Sequence[ET.Element], tag: str, default: str) -> Tuple[str, Optional[ET.Element]]:
        """Effective value and the section that sets it. Later sections win, as in Wazuh."""
        for section in reversed(sections):
            child = section.find(tag)
            if child is not None and (child.text or "").strip():
                return (child.text or "").strip(), section
        return default, sections[-1] if sections else None

    def evidence(self, element: Optional[ET.Element]):
        return self.document.evidence(element if element is not None else self.document.root)


def load_wazuh(path: str) -> _Config:
    data = read_input(path, WazuhConfigError, "Wazuh configuration")
    text = data.decode("utf-8-sig", errors="replace")
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):
        raise WazuhConfigError("DOCTYPE and entity declarations are not accepted in %s" % path)
    # ossec.conf may hold several root elements. The wrapper stays on the first line so
    # that evidence line numbers match the file.
    wrapped = "<secureflow>%s</secureflow>" % re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        raise WazuhConfigError("Invalid XML in %s: %s" % (path, exc)) from exc
    config = _Config(XmlDocument(path=Path(path).name, text=wrapped, root=root, vendor="wazuh", version=None, data=data))
    if not config.blocks:
        raise WazuhConfigError("No <ossec_config> block in %s" % path)
    return config


def _transport(config: _Config, control: ControlBuilder) -> None:
    listeners = config.sections("remote")
    if listeners:
        control.evaluated("WZH-REM-001", "No syslog listener accepts arbitrary sources.")
        control.evaluated("WZH-REM-002", "Only the secure agent channel is used.", [config.evidence(listeners[0])])
    for listener in listeners:
        if config.value([listener], "connection", "secure")[0].lower() != "syslog":
            continue
        networks = [(item.text or "").strip() for item in listener.findall("allowed-ips")]
        if not networks or any(net in ("any", "::/0") or net.endswith("/0") for net in networks):
            control.finding("WZH-REM-001", config.evidence(listener))
        else:
            control.finding("WZH-REM-002", config.evidence(listener), result=Status.UNVERIFIED)
    clients = config.sections("client")
    if clients:
        cipher, section = config.value(clients, "crypto_method", "aes")
        control.evaluated("WZH-REM-003", "The agent uses %s." % cipher)
        if cipher.lower() != "aes":
            control.finding("WZH-REM-003", config.evidence(section), "crypto_method is %s." % cipher)


def _enrollment(config: _Config, control: ControlBuilder) -> None:
    auth = config.sections("auth")
    if auth and config.value(auth, "disabled", "no")[0] != "yes":
        password, section = config.value(auth, "use_password", "no")
        authority = config.value(auth, "ssl_agent_ca", "")[0]
        control.evaluated("WZH-ENR-001", "Enrollment requires a password or a client certificate.", [config.evidence(section)])
        if password != "yes" and not authority:
            control.finding("WZH-ENR-001", config.evidence(section))
    clients = config.sections("client")
    if clients:
        blocks = [block for client in clients for block in client.findall("enrollment")]
        if not blocks or config.value(blocks, "enabled", "yes")[0] != "no":
            control.evaluated("WZH-ENR-002", "The agent verifies the manager certificate.")
            if not config.value(blocks, "server_ca_path", "")[0]:
                control.finding("WZH-ENR-002", config.evidence(blocks[-1] if blocks else clients[-1]), result=Status.UNVERIFIED)


def _coverage(config: _Config, control: ControlBuilder, manager: bool) -> None:
    modules: List[Tuple[str, Tuple[str, ...], str, str, str, str]] = [
        ("WZH-MON-001", ("syscheck",), "disabled", "yes", "no", "File integrity monitoring"),
        ("WZH-MON-002", ("sca",), "enabled", "no", "yes", "Configuration assessment"),
        ("WZH-MON-004", ("rootcheck",), "disabled", "yes", "no", "Rootkit and anomaly detection"),
    ]
    if manager:
        modules.insert(2, ("WZH-MON-003", ("vulnerability-detection", "vulnerability-detector"), "enabled", "no", "yes",
                           "Vulnerability detection"))
    for check_id, tags, option, off, default, label in modules:
        sections = config.sections(*tags)
        if not sections:
            control.finding("WZH-CFG-001", config.evidence(config.blocks[0]),
                            "%s has no <%s> section in this file." % (label, tags[0]), result=Status.UNVERIFIED)
            continue
        value, section = config.value(sections, option, default)
        control.evaluated(check_id, "%s is enabled." % label, [config.evidence(section)])
        if value.lower() == off:
            control.finding(check_id, config.evidence(section))


def _retention(config: _Config, control: ControlBuilder) -> None:
    sections = config.sections("global")
    output, section = config.value(sections, "jsonout_output", "yes")
    control.evaluated("WZH-EVT-001", "Alerts are written as JSON.")
    if output == "no":
        control.finding("WZH-EVT-001", config.evidence(section))
    archives = [config.value(sections, name, "no")[0] for name in ("logall", "logall_json")]
    control.evaluated("WZH-EVT-002", "Raw events are archived.")
    if "yes" not in archives:
        control.finding("WZH-EVT-002", config.evidence(section if section is not None else config.blocks[0]), result=Status.UNVERIFIED)


def _indexer(config: _Config, control: ControlBuilder) -> None:
    sections = config.sections("indexer")
    if not sections or config.value(sections, "enabled", "yes")[0] == "no":
        return
    control.evaluated("WZH-IDX-001", "Every indexer host uses HTTPS.", [config.evidence(sections[-1])])
    for section in sections:
        for host in section.findall("./hosts/host"):
            if (host.text or "").strip().lower().startswith("http://"):
                control.finding("WZH-IDX-001", config.evidence(host))


def _cluster(config: _Config, control: ControlBuilder) -> None:
    sections = config.sections("cluster")
    if not sections or config.value(sections, "disabled", "no")[0] == "yes":
        return
    key, section = config.value(sections, "key", "")
    control.evaluated("WZH-CLU-001", "The cluster key has the required format.")
    if not re.match(r"^[A-Za-z0-9_]{32}$", key) or len(set(key)) < 4:
        control.finding("WZH-CLU-001", config.evidence(section),
                        "The cluster is enabled without a key." if not key else "The cluster key is not a random 32-character value.")


def audit_wazuh(path: str) -> AuditResult:
    config = load_wazuh(path)
    # Agents declare <client>; every other ossec.conf belongs to a manager.
    manager = not config.sections("client")
    transport = ControlBuilder("event-transport", "Event transport", "No listener or client is declared.")
    enrollment = ControlBuilder("agent-enrollment", "Agent enrollment", "The enrollment service is not declared or is disabled.")
    coverage = ControlBuilder("monitoring-coverage", "Monitoring coverage")
    controls = [transport, enrollment, coverage]
    _transport(config, transport)
    _enrollment(config, enrollment)
    _coverage(config, coverage, manager)
    if manager:
        retention = ControlBuilder("event-retention", "Event output and retention")
        indexer = ControlBuilder("indexer-transport", "Indexer connection", "No indexer connection is configured.")
        cluster = ControlBuilder("cluster-security", "Cluster security", "The cluster is not configured or is disabled.")
        controls += [retention, indexer, cluster]
        _retention(config, retention)
        _indexer(config, indexer)
        _cluster(config, cluster)
    return AuditResult(
        outcomes=[control.build() for control in controls],
        limitations=list(LIMITATIONS),
        details={"role": "manager" if manager else "agent"},
    )
