"""Shared translation of pfSense and OPNsense exports (both configure the pf packet filter)."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from .ir import (
    ALL_PROTOCOLS,
    ANY,
    BLOCK,
    PASS,
    AdminService,
    Alias,
    AliasResolver,
    Firewall,
    Forward,
    Interface,
    Rule,
    Service,
    Tunnel,
)
from .model import ConfigParseError, FirewallConfig, FirewallError
from .sets import ALL_ADDRESSES, ALL_PORTS, DYNAMIC, FuzzySet, parse_address, parse_ports, union_of

_DYNAMIC_ADDRESSES = ("dhcp", "pppoe", "ppp", "pptp", "l2tp", "dhcp6")
_FIREWALL_NAMES = ("(self)", "self", "thisfirewall")
_PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fd00::/8", "fe80::/10")
# Match options that depend on something the evaluator does not model.
_CONDITIONS = ("sched", "os", "tagged", "tcpflags1", "icmptype", "icmp6-type", "vlanprio", "received-on", "prio")
_ALIAS_KINDS = {"host": "address", "network": "address", "networkgroup": "address", "port": "port"}
_WELL_KNOWN_PORTS = {
    "ssh": "22", "telnet": "23", "smtp": "25", "domain": "53", "http": "80", "pop3": "110", "ntp": "123",
    "imap": "143", "snmp": "161", "ldap": "389", "https": "443", "ldaps": "636", "imaps": "993", "pop3s": "995",
    "microsoft-ds": "445", "ms-sql-s": "1433", "mysql": "3306", "rfb": "5900", "isakmp": "500", "ftp": "21",
}


def parse_xml(path: str, root_tag: str, error: type = ConfigParseError) -> FirewallConfig:
    config_path = Path(path)
    if not config_path.is_file():
        raise FirewallError("Configuration file not found: %s" % path)
    return xml_config(path, config_path.read_bytes(), root_tag, error)


def xml_config(path: str, data: bytes, root_tag: str, error: type = ConfigParseError) -> FirewallConfig:
    text = data.decode("utf-8-sig", errors="replace")
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):
        raise error("DOCTYPE and entity declarations are not accepted in %s" % path)
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise error("Invalid XML in %s: %s" % (path, exc)) from exc
    if root.tag != root_tag:
        raise error("Root element is not <%s>: %s" % (root_tag, root.tag))
    version = (root.findtext("version") or "").strip() or None
    return FirewallConfig(path=path, text=text, root=root, vendor=root_tag, version=version, data=data)


def text_of(element: Optional[ET.Element], default: str = "") -> str:
    return default if element is None else (element.text or "").strip() or default


def flag(element: Optional[ET.Element]) -> bool:
    """A pf boolean: an empty element counts as set."""
    if element is None:
        return False
    if element.text and element.text.strip():
        return element.text.strip().lower() in ("1", "true", "enabled", "yes", "on")
    return True


def stable_ids(nodes: Sequence[ET.Element], native: Sequence[str], prefix: str) -> List[str]:
    """Use the vendor's identifier when it is unique; otherwise derive one from the content."""
    ids: List[str] = []
    for node, name in zip(nodes, native):
        if not name or native.count(name) > 1:
            raw = re.sub(r">\s+<", "><", ET.tostring(node, encoding="unicode").strip())
            name = "%s-%s" % (prefix, hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10])
        base, copy = name, 2
        while name in ids:
            name, copy = "%s-%d" % (base, copy), copy + 1
        ids.append(name)
    return ids


def protocols_of(text: str) -> FrozenSet[str]:
    lowered = text.lower()
    if lowered in ("", ANY):
        return ALL_PROTOCOLS
    return frozenset("icmp" if name in ("ipv6-icmp", "icmp6") else name for name in lowered.split("/"))


def versions_of(text: str) -> FrozenSet[int]:
    return {"inet6": frozenset({6}), "inet46": frozenset({4, 6})}.get(text.lower(), frozenset({4}))


class PfAdapter:
    """Builds the neutral model. Subclasses add what differs between the two products."""

    def __init__(self, config: FirewallConfig) -> None:
        self.config = config
        self.model = Firewall(config)
        self.groups: Dict[str, Tuple[str, ...]] = {}

    def build(self) -> Firewall:
        self._interfaces()
        self.model.groups = self.groups
        self.model.aliases = self.aliases()
        self._addresses = AliasResolver(self._kind("address"), self._literal_address, ALL_ADDRESSES)
        self._ports = AliasResolver(self._kind("port"), self._literal_port, ALL_PORTS)
        self._settings()
        self.model.filter_node = self.config.find("filter")
        self.model.rules = self.rules()
        self.model.forwards = self.forwards()
        self.model.auto_rules = self._auto_rules()
        return self.model

    # --- objects ---------------------------------------------------------------------

    def _kind(self, kind: str) -> Dict[str, Alias]:
        # A wrong-kind alias stays in the map as "other" so that it is reported as unknown.
        return {name: alias for name, alias in self.model.aliases.items() if alias.kind in (kind, "other")}

    def _interfaces(self) -> None:
        section = self.config.find("interfaces")
        self.model.interfaces_node = section
        for index, node in enumerate(section if section is not None else ()):
            name = node.tag.lower()
            address = text_of(node.find("ipaddr"))
            ranges = []
            network = FuzzySet()
            parsed = parse_address(address)
            if parsed is not None:
                ranges += list(parsed.certain)
                network = parse_address("%s/%s" % (address, text_of(node.find("subnet"), "32"))) or parsed
            elif address.lower() in _DYNAMIC_ADDRESSES:
                ranges.append((DYNAMIC, index, index))
                network = FuzzySet(tuple(ranges), ALL_ADDRESSES, unknown=("the %s network" % name,))
            address6 = text_of(node.find("ipaddrv6"))
            parsed6 = parse_address(address6)
            if parsed6 is not None:
                ranges += list(parsed6.certain)
                network = network.union(parse_address("%s/%s" % (address6, text_of(node.find("subnetv6"), "128"))) or parsed6)
            is_wan = name == "wan" or (
                name != "lan" and (bool(text_of(node.find("gateway"))) or address.lower() in _DYNAMIC_ADDRESSES)
            )
            self.model.interfaces.append(
                Interface(
                    name=name,
                    node=node,
                    label=text_of(node.find("descr")),
                    address=address,
                    ip_set=FuzzySet.of(ranges),
                    network=network,
                    ipv6="" if address6.lower() == "none" else address6,
                    wan=is_wan,
                    enabled=flag(node.find("enable")),
                    segment=not is_wan and name != "lan",
                )
            )
        for entry in self.config.findall("./ifgroups/ifgroupentry"):
            members = tuple(re.split(r"[\s,]+", text_of(entry.find("members")).lower()))
            self.groups[text_of(entry.find("ifname")).lower()] = tuple(name for name in members if name)

    def aliases(self) -> Dict[str, Alias]:
        found: Dict[str, Alias] = {}
        for node in self.config.findall("./aliases/alias"):
            kind = text_of(node.find("type"), "host").lower()
            name = text_of(node.find("name"))
            found[name] = Alias(
                name=name,
                type=kind,
                kind=_ALIAS_KINDS.get(kind, "other"),
                values=tuple(text_of(node.find("address")).split()),
                node=node,
                description=text_of(node.find("descr")),
                store="legacy",
            )
        return found

    def _literal_address(self, name: str) -> Optional[FuzzySet]:
        lowered = name.lower()
        if lowered == ANY:
            return FuzzySet.everything()
        if lowered in _FIREWALL_NAMES:
            return union_of(item.ip_set for item in self.model.interfaces)
        for item in self.model.interfaces:
            if lowered == item.name:
                return item.network if item.network.possible else FuzzySet.unresolved("the %s network" % item.name)
            if lowered == item.name + "ip":
                return item.ip_set if item.ip_set.possible else FuzzySet.unresolved("the %s address" % item.name)
        return parse_address(name)

    @staticmethod
    def _literal_port(name: str) -> Optional[FuzzySet]:
        if name.lower() == ANY:
            return FuzzySet.everything(ALL_PORTS)
        return parse_ports(_WELL_KNOWN_PORTS.get(name.lower(), name))

    def address_set(self, spec: str) -> FuzzySet:
        """Resolve a written address spec: ``any``, a comma-separated list, or a negated one."""
        if not spec:
            return FuzzySet.unresolved("an empty address")
        negated = spec.startswith("!")
        result = self._addresses.resolve([t for t in re.split(r"[\s,]+", spec[1:] if negated else spec) if t])
        return result.inverted() if negated else result

    def port_set(self, spec: str) -> FuzzySet:
        return self._ports.resolve([t for t in re.split(r"[\s,]+", spec) if t]) if spec else FuzzySet.everything(ALL_PORTS)

    def expand(self, names: str) -> Tuple[str, ...]:
        result: List[str] = []
        for name in (part.strip() for part in names.lower().split(",")):
            result += self.groups.get(name, (name,) if name else ())
        return tuple(dict.fromkeys(result)) or (ANY,)

    # --- rules -----------------------------------------------------------------------

    @staticmethod
    def address_spec(element: Optional[ET.Element]) -> str:
        """``any``, a name or an address; ``!`` marks a negated spec."""
        if element is None:
            return ""
        negation = element.find("not")
        prefix = "!" if negation is not None and text_of(negation) != "0" else ""
        for child in element:
            if child.tag == ANY:
                return ANY
            if child.tag in ("network", "thisfirewall", "address"):
                value = text_of(child, "(self)" if child.tag == "thisfirewall" else "")
                return ANY if value.lower() == ANY else prefix + value if value else ""
        return ""

    @staticmethod
    def port_spec(element: Optional[ET.Element]) -> str:
        if element is None:
            return ""
        port = text_of(element.find("port"))
        return "" if port.lower() == ANY else port

    def is_disabled(self, node: ET.Element) -> bool:
        # pfSense tests the presence of the element, not its text.
        return node.find("disabled") is not None

    def legacy_rules(self) -> List[Rule]:
        nodes = self.config.findall("./filter/rule")
        native = [text_of(node.find("tracker")) or node.get("uuid", "") for node in nodes]
        rules = []
        for node, rule_id in zip(nodes, stable_ids(nodes, native, "rule")):
            written = text_of(node.find("interface")).lower()
            floating = node.find("floating") is not None
            protocol = text_of(node.find("protocol"), ANY).lower()
            source, destination = self.address_spec(node.find("source")), self.address_spec(node.find("destination"))
            family = text_of(node.find("ipprotocol"), "inet").lower()
            port = self.port_spec(node.find("destination"))
            rules.append(
                Rule(
                    id=rule_id,
                    node=node,
                    action=text_of(node.find("type"), PASS).lower(),
                    interface=written,
                    interfaces=self.expand(written),
                    source=source,
                    destination=destination,
                    source_set=self.address_set(source),
                    destination_set=self.address_set(destination),
                    protocol=protocol,
                    port=port,
                    services=(
                        Service(protocols_of(protocol), self.port_set(port), self.port_set(self.port_spec(node.find("source")))),
                    ),
                    direction=text_of(node.find("direction"), "in").lower() if floating else "in",
                    versions=versions_of(family),
                    explicit_ipv6=family in ("inet6", "inet46") or protocol in ("icmp6", "ipv6-icmp"),
                    description=text_of(node.find("descr")),
                    enabled=not self.is_disabled(node),
                    log=flag(node.find("log")),
                    quick=flag(node.find("quick")) if floating else True,
                    floating=floating,
                    conditions=self._conditions(node),
                    link=text_of(node.find("associated-rule-id")),
                )
            )
        return rules

    @staticmethod
    def _conditions(node: ET.Element) -> Tuple[str, ...]:
        return tuple(tag for tag in _CONDITIONS if text_of(node.find(tag)) not in ("", ANY))

    def order(self, rule: Rule) -> int:
        """pf evaluates floating rules, then interface groups, then single interfaces."""
        return 0 if rule.floating else 1 if rule.interface in self.groups else 2

    def rules(self) -> List[Rule]:
        return sorted(self.legacy_rules(), key=self.order)

    def forwards(self) -> List[Forward]:
        nodes = self.config.findall("./nat/rule")
        result = []
        for node, forward_id in zip(nodes, stable_ids(nodes, [node.get("uuid", "") for node in nodes], "nat")):
            written = text_of(node.find("interface")).lower()
            source, external = self.address_spec(node.find("source")), self.address_spec(node.find("destination"))
            external_port, local_port = self.port_spec(node.find("destination")), text_of(node.find("local-port"))
            target = text_of(node.find("target"))
            link = text_of(node.find("associated-rule-id"))
            result.append(
                Forward(
                    id=forward_id,
                    node=node,
                    interface=written,
                    interfaces=self.expand(written),
                    protocols=protocols_of(text_of(node.find("protocol"), "tcp" if self.config.vendor == "pfsense" else ANY)),
                    source=source or ANY,
                    source_set=self.address_set(source or ANY),
                    external=external,
                    external_set=self.address_set(external or ANY),
                    external_port=external_port,
                    external_ports=self.port_set(external_port),
                    target=target,
                    target_set=self.address_set(target),
                    local_port=local_port,
                    local_ports=self.port_set(local_port or external_port),
                    enabled=not self.is_disabled(node),
                    description=text_of(node.find("descr")),
                    passes=PASS in (link, text_of(node.find("pass"))),
                    excluded=flag(node.find("nordr")),
                    link=link,
                )
            )
        return result

    # --- settings --------------------------------------------------------------------

    def ssh_enabled(self, node: ET.Element) -> bool:
        return flag(node.find("enable")) or flag(node.find("enabled"))

    def antilockout(self) -> bool:
        return self.config.find("./system/webgui/noantilockout") is None

    def _settings(self) -> None:
        model, config = self.model, self.config
        webgui = config.find("./system/webgui")
        protocol = text_of(webgui.find("protocol") if webgui is not None else None, "https").lower()
        port = text_of(webgui.find("port") if webgui is not None else None, "80" if protocol == "http" else "443")
        model.webgui = AdminService(webgui is not None, protocol, port, webgui)
        ssh = config.find("./system/ssh")
        if ssh is not None:
            model.ssh = AdminService(self.ssh_enabled(ssh), "ssh", text_of(ssh.find("port"), "22"), ssh)
        syslog = config.find("syslog")
        model.syslog_node = syslog
        if syslog is not None:
            model.syslog = [
                text_of(syslog.find(tag))
                for tag in ("remoteserver", "remoteserver2", "remoteserver3")
                if text_of(syslog.find(tag))
            ]
        for path in ("./ntp/timeservers", "./system/timeservers", "./ntp"):
            node = config.find(path)
            if node is not None and (model.ntp_node is None or text_of(node)):
                model.ntp_node = node
                model.ntp = text_of(node).split()
                if model.ntp:
                    break
        ipsec, openvpn = config.find("ipsec"), config.find("openvpn")
        model.vpn_section = ipsec is not None or openvpn is not None
        for phase in ipsec.findall("phase1") if ipsec is not None else []:
            model.tunnels.append(Tunnel("ipsec", text_of(phase.find("mode")).lower(), phase))
        for child in openvpn if openvpn is not None else []:
            if child.tag in ("openvpn-server", "openvpn-client"):
                model.tunnels.append(Tunnel("openvpn", text_of(child.find("mode")).lower(), child))

    def _auto_rules(self) -> List[Rule]:
        rules = []
        everything = FuzzySet.everything()
        private = union_of(parse_address(text) or FuzzySet() for text in _PRIVATE)
        for item in self.model.interfaces:
            if flag(item.node.find("blockpriv")):
                rules.append(
                    Rule(
                        "auto-private-%s" % item.name, item.node, BLOCK, (item.name,), "private networks", ANY, private,
                        everything, (Service(),), versions=frozenset({4, 6}), auto=True,
                        description="Block private networks on %s" % item.name,
                    )
                )
        names = [item.name for item in self.model.interfaces]
        ports = [s.port for s in (self.model.webgui, self.model.ssh) if s.enabled and s.port.isdigit()]
        if self.antilockout() and names and ports:
            name = "lan" if "lan" in names else "opt1" if "opt1" in names else names[0]
            rules.append(
                Rule(
                    "auto-antilockout", self.config.find("./system/webgui"), PASS, (name,), ANY, "(self)", everything,
                    self.address_set("(self)"),
                    (Service(frozenset({"tcp"}), union_of([parse_ports(p) or FuzzySet() for p in ports], ALL_PORTS)),),
                    versions=frozenset({4, 6}), auto=True, description="Anti-lockout rule on %s" % name,
                )
            )
        return rules
