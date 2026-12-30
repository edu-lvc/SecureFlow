"""OPNsense adapter.

OPNsense stores rules in two places: the older ``<filter><rule>`` list, shared with
pfSense, and the newer ``OPNsense/Firewall/Filter`` model (``/ui/firewall/filter``).  Both
can be active at the same time and are merged here in the order the product applies them.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Dict, List, Tuple

from .ir import ANY, PASS, Alias, Firewall, Forward, Rule, Service, Tunnel
from .model import FirewallConfig
from .pf import _ALIAS_KINDS, PfAdapter, flag, parse_xml, protocols_of, stable_ids, text_of, versions_of

MVC_RULES = "./OPNsense/Firewall/Filter/rules"
MVC_ALIASES = "./OPNsense/Firewall/Alias/aliases"
_MVC_CONDITIONS = ("sched", "tcpflags1", "tagged", "icmptype", "icmp6type", "prio", "received-on")


def _number(node: ET.Element, tag: str, default: int) -> int:
    text = text_of(node.find(tag))
    return int(text) if text.isdigit() else default


class OpnsenseAdapter(PfAdapter):
    def is_disabled(self, node: ET.Element) -> bool:
        # Written as <disabled>1</disabled>; 0 and an empty element of the newer model mean enabled.
        element = node.find("disabled")
        if element is None:
            return False
        if node.get("uuid") and node.find("sequence") is not None:
            return text_of(element) == "1"
        return text_of(element, "1") != "0"

    def ssh_enabled(self, node: ET.Element) -> bool:
        return node.find("enabled") is not None and text_of(node.find("enabled")) != "0"

    def antilockout(self) -> bool:
        if not super().antilockout():
            return False
        return not any(
            text_of(node) == "1" for node in self.config.root.iterfind("./OPNsense/Firewall/Filter//no_antilockout")
        )

    def aliases(self) -> Dict[str, Alias]:
        found = super().aliases()
        for node in self.config.findall(MVC_ALIASES + "/alias"):
            name, kind = text_of(node.find("name")), text_of(node.find("type"), "host").lower()
            found[name] = Alias(
                name=name,
                type=kind,
                # A disabled alias is empty at run time, so rules that use it cannot be evaluated.
                kind=_ALIAS_KINDS.get(kind, "other") if text_of(node.find("enabled"), "1") == "1" else "other",
                values=tuple(text_of(node.find("content")).split()),
                node=node,
                description=text_of(node.find("description")),
                store="mvc",
            )
        return found

    def _mvc_rules(self) -> List[Rule]:
        nodes = self.config.findall(MVC_RULES + "/rule")
        rules = []
        for node, rule_id in zip(nodes, stable_ids(nodes, [n.get("uuid", "") for n in nodes], "rule")):
            written = text_of(node.find("interface")).lower()
            protocol = text_of(node.find("protocol"), ANY).lower()
            family = text_of(node.find("ipprotocol"), "inet").lower()
            port = text_of(node.find("destination_port"))
            inverted = text_of(node.find("interfacenot")) == "1"
            interfaces = self.expand(written)
            if inverted:
                interfaces = tuple(i.name for i in self.model.interfaces if i.name not in interfaces) or ("(none)",)
            source, destination = (
                ("!" if text_of(node.find(side + "_not")) == "1" else "") + text_of(node.find(side + "_net"), ANY)
                for side in ("source", "destination")
            )
            rules.append(
                Rule(
                    id=rule_id,
                    node=node,
                    action=text_of(node.find("action"), PASS).lower(),
                    interface=("!" if inverted else "") + written,
                    interfaces=interfaces,
                    source=source,
                    destination=destination,
                    source_set=self.address_set(source),
                    destination_set=self.address_set(destination),
                    protocol=protocol,
                    port=port,
                    services=(
                        Service(protocols_of(protocol), self.port_set(port), self.port_set(text_of(node.find("source_port")))),
                    ),
                    direction=text_of(node.find("direction"), "in").lower(),
                    versions=versions_of(family),
                    explicit_ipv6=family in ("inet6", "inet46"),
                    description=text_of(node.find("description")),
                    enabled=text_of(node.find("enabled"), "1") == "1",
                    log=flag(node.find("log")),
                    quick=text_of(node.find("quick"), "1") == "1",
                    floating=inverted or "," in written or not written,
                    conditions=tuple(t for t in _MVC_CONDITIONS if text_of(node.find(t)) not in ("", ANY)),
                )
            )
        return rules

    def rules(self) -> List[Rule]:
        # Priority classes are shared; inside a class the newer model is registered first.
        newer = self._mvc_rules()
        ranked: List[Tuple[Tuple[int, int, int], Rule]] = [
            ((self.order(rule), 0, _number(rule.node, "sequence", 1)), rule) for rule in newer
        ]
        ranked += [((self.order(rule), 1, 0), rule) for rule in self.legacy_rules()]
        return [rule for _, rule in sorted(ranked, key=lambda item: item[0])]

    def forwards(self) -> List[Forward]:
        return sorted(super().forwards(), key=lambda item: _number(item.node, "sequence", 0))

    def _settings(self) -> None:
        super()._settings()
        model, config = self.model, self.config
        syslog = config.find("./OPNsense/Syslog")
        if syslog is not None:
            model.syslog_node = syslog
            if text_of(syslog.find("./general/enabled"), "1") == "1":
                model.syslog += [
                    text_of(item.find("hostname"))
                    for item in syslog.findall("./destinations/destination")
                    if text_of(item.find("enabled"), "1") == "1" and text_of(item.find("hostname"))
                ]
        for connection in config.findall("./OPNsense/Swanctl/Connections/Connection"):
            aggressive = text_of(connection.find("aggressive")) == "1"
            model.tunnels.append(Tunnel("ipsec", "aggressive" if aggressive else "main", connection))
        for instance in config.findall("./OPNsense/OpenVPN/Instances/Instance"):
            model.tunnels.append(Tunnel("openvpn", "tls", instance))


def parse_opnsense(path: str) -> FirewallConfig:
    return parse_xml(path, "opnsense")


def build(config: FirewallConfig) -> Firewall:
    return OpnsenseAdapter(config).build()
